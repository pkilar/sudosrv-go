// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// shutDownable starts a handler whose server can be told to shut down, and
// completes the hello exchange.
func shutDownable(t *testing.T, cfg *config.Config, prepare func(*Handler)) (*liveHandler, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	lh := startHandler(t, cfg, func(h *Handler) {
		h.ctx = ctx
		lingerLong(h)
		if prepare != nil {
			prepare(h)
		}
	})
	failPromptly(t, lh)
	lh.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "t"}}})
	lh.reply(t)
	return lh, cancel
}

func requireShutdownNotice(t *testing.T, lh *liveHandler) {
	t.Helper()
	if got := lh.reply(t).GetError(); got != logsrvclient.ShutdownReason {
		t.Fatalf("error from the server = %q, want %q", got, logsrvclient.ShutdownReason)
	}
	lh.expectClosed(t)
	lh.expectReturned(t)
}

// An upstream that goes away must not look like one that took everything.
func TestShutdownIsAnnouncedToAnUnfinishedExchange(t *testing.T) {
	cases := map[string]struct {
		idle    time.Duration
		send    []*pb.ClientMessage
		replies int
	}{
		"nothing sent yet":             {},
		"nothing sent, idle_timeout":   {idle: time.Hour},
		"event-only session open":      {send: []*pb.ClientMessage{acceptFrom("alice", false)}},
		"I/O session open":             {send: []*pb.ClientMessage{acceptFrom("alice", true)}, replies: 1},
		"I/O session and idle_timeout": {idle: time.Hour, send: []*pb.ClientMessage{acceptFrom("alice", true)}, replies: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := templatedLocalConfig(t)
			cfg.Server.IdleTimeout = tc.idle
			lh, shutDown := shutDownable(t, cfg, nil)
			for _, msg := range tc.send {
				lh.send(t, msg)
			}
			for range tc.replies {
				lh.reply(t)
			}

			shutDown()
			requireShutdownNotice(t, lh)
		})
	}
}

func TestShutdownSaysNothingToAFinishedExchange(t *testing.T) {
	for name, msg := range map[string]*pb.ClientMessage{"reject": rejectFor("no"), "alert": alertFor("no")} {
		t.Run(name, func(t *testing.T) {
			lh, shutDown := shutDownable(t, templatedLocalConfig(t), nil)
			lh.send(t, msg)
			// A pipe write returns once it is read, and the handler reads
			// again only after it has dealt with the message.
			if _, err := lh.conn.Write([]byte{0}); err != nil {
				t.Fatalf("Write: %v", err)
			}

			shutDown()
			lh.expectClosed(t)
			lh.expectReturned(t)
		})
	}
}

// A message that was handled is still answered, and a failure that the shutdown
// caused is not reported as a refusal.
func TestShutdownWhileAMessageIsBeingHandled(t *testing.T) {
	cases := map[string]struct {
		response *pb.ServerMessage
		err      error
		want     string
	}{
		"answered": {
			response: &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}},
			want:     "stored",
		},
		"refused": {
			response: &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "disk full"}},
			want:     "disk full",
		},
		"failed": {err: context.Canceled, want: logsrvclient.ShutdownReason},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var shutDown context.CancelFunc
			session := &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
				shutDown()
				return tc.response, tc.err
			}}
			lh, cancel := shutDownable(t, templatedLocalConfig(t), func(h *Handler) {
				h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
					return session, nil
				}
			})
			shutDown = cancel
			lh.send(t, acceptFrom("alice", true))

			got := lh.reply(t)
			if text := got.GetLogId() + got.GetError(); text != tc.want {
				t.Fatalf("reply = %q, want %q", text, tc.want)
			}
		})
	}
}

// cancelOnWrite starts the shutdown as soon as the server has written, which is
// its ServerHello.
type cancelOnWrite struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelOnWrite) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.cancel()
	return n, err
}

// delayedProxy forwards to addr, delivering bytes and the end of each stream
// after lag. Its own TCP stack acknowledges everything at once, so only what the
// server says can tell the client its records went nowhere.
func delayedProxy(t *testing.T, addr string, lag time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	forward := func(dst, src *net.TCPConn) {
		type chunk struct {
			data []byte
			due  time.Time
		}
		chunks := make(chan chunk, 64)
		wg.Go(func() {
			defer close(chunks)
			for {
				buf := make([]byte, 32<<10)
				n, err := src.Read(buf)
				if n > 0 {
					chunks <- chunk{buf[:n], time.Now().Add(lag)}
				}
				if err != nil {
					chunks <- chunk{nil, time.Now().Add(lag)}
					return
				}
			}
		})
		for c := range chunks {
			time.Sleep(time.Until(c.due)) // the simulated latency
			if c.data == nil {
				_ = dst.CloseWrite()
				continue
			}
			_, _ = dst.Write(c.data)
		}
	}
	wg.Go(func() {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = client.Close() }()
		server, err := net.Dial("tcp", addr)
		if err != nil {
			t.Errorf("dial: %v", err)
			return
		}
		defer func() { _ = server.Close() }()
		down, downOK := client.(*net.TCPConn)
		up, upOK := server.(*net.TCPConn)
		if !downOK || !upOK {
			t.Errorf("proxying a %T and a %T, not TCP connections", client, server)
			return
		}
		var both sync.WaitGroup
		both.Go(func() { forward(up, down) })
		both.Go(func() { forward(down, up) })
		both.Wait()
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// A relay delivering a reject to an upstream that begins to shut down before the
// record reaches it keeps the journal.
func TestRelayKeepsARecordTheShuttingDownUpstreamNeverRead(t *testing.T) {
	logDir := t.TempDir()
	cfg := templatedLocalConfig(t)
	cfg.LocalStorage.LogDirectory = logDir
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		NewHandlerWithContext(ctx, cancelOnWrite{conn, cancel}, cfg, nil).Handle()
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-served
	})

	cache := t.TempDir()
	journal := filepath.Join(cache, uuid.New().String()+".log")
	want := frames(t, rejectFor("denied"))
	if err := os.WriteFile(journal, want, 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	relayCfg := &config.RelayConfig{
		UpstreamHost:        delayedProxy(t, ln.Addr().String(), 30*time.Millisecond),
		RelayCacheDirectory: cache,
		ConnectTimeout:      5 * time.Second,
		ResponseTimeout:     5 * time.Second,
	}

	err = relay.FlushOrphanedFile(t.Context(), journal, relayCfg)
	if err == nil || errors.Is(err, relay.ErrUpstreamRejected) {
		t.Fatalf("flush = %v, want a failure that is retried", err)
	}
	if got, err := os.ReadFile(journal); err != nil || string(got) != string(want) {
		t.Errorf("journal after the flush = %d bytes, %v; want it unchanged", len(got), err)
	}
}
