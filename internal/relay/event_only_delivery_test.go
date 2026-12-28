// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"
)

// exchange is what an upstream does once the handshake is over. conn is the
// server's side of the connection.
type exchange func(proc protocol.Processor, conn net.Conn)

// startExchangeUpstream handles its n-th connection with the n-th exchange, and
// any further one with the last.
func startExchangeUpstream(t *testing.T, serverTLS *tls.Config, exchanges ...exchange) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if serverTLS != nil {
		ln = tls.NewListener(ln, serverTLS)
	}
	var (
		wg   sync.WaitGroup
		next atomic.Int32
	)
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			handle := exchanges[min(int(next.Add(1)), len(exchanges))-1]
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				proc := protocol.NewProcessor(conn, conn)
				if _, err := proc.ReadClientMessage(); err != nil { // ClientHello
					return
				}
				if err := proc.WriteServerMessage(&pb.ServerMessage{
					Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}},
				}); err != nil {
					return
				}
				handle(proc, conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func errorReply(text string) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: text}}
}

func abortReply(text string) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: text}}
}

// takeAndClose reads the whole session and closes, as sudo_logsrvd does.
func takeAndClose(proc protocol.Processor, _ net.Conn) { drain(proc) }

// takeThenReply reads the whole session before answering.
func takeThenReply(replies ...*pb.ServerMessage) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		drain(proc)
		for _, r := range replies {
			_ = proc.WriteServerMessage(r)
		}
	}
}

// refuseAtOnce answers the first record without waiting for the rest.
func refuseAtOnce(reply *pb.ServerMessage) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		_ = proc.WriteServerMessage(reply)
		drain(proc)
	}
}

// tcpUnder is the TCP connection of an upstream's side of an exchange.
func tcpUnder(t *testing.T, conn net.Conn) *net.TCPConn {
	if secured, ok := conn.(*tls.Conn); ok {
		conn = secured.NetConn()
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		t.Errorf("upstream connection is a %T", conn)
		return &net.TCPConn{} // its methods only return errors
	}
	return tcp
}

// reset reads the whole session and then drops the connection with a reset.
func reset(t *testing.T) exchange {
	return func(proc protocol.Processor, conn net.Conn) {
		drain(proc)
		tcp := tcpUnder(t, conn)
		_ = tcp.SetLinger(0)
		_ = tcp.Close()
	}
}

// replyBytes reads the whole session and answers with raw bytes.
func replyBytes(raw []byte) exchange {
	return func(proc protocol.Processor, conn net.Conn) {
		drain(proc)
		_, _ = conn.Write(raw)
	}
}

// neverClose reads the whole session and keeps the connection open until the
// test releases it.
func neverClose(release <-chan struct{}) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		drain(proc)
		<-release
	}
}

// eventSession is a parked event-only journal: an accept, a sub-command and the
// exit.
func eventSession(t *testing.T) (parkedJournal, []byte) {
	t.Helper()
	j := newParkedJournal(t, eventOnlyAccept(), eventOnlyAccept(), exitMsg())
	return j, readBytes(t, j.path)
}

func flushParked(t *testing.T, j parkedJournal, cfg *config.RelayConfig) error {
	t.Helper()
	cfg.RelayCacheDirectory = j.dir
	return FlushOrphanedFile(t.Context(), j.path, cfg)
}

func requireParkedAs(t *testing.T, path, suffix string, want []byte) {
	t.Helper()
	requireGone(t, path, path+FlushingSuffix)
	if got := readBytes(t, path+suffix); !bytes.Equal(got, want) {
		t.Errorf("%s = %d bytes, want %d unchanged", suffix, len(got), len(want))
	}
}

func requireKeptForRetry(t *testing.T, j parkedJournal, want []byte) {
	t.Helper()
	requireGone(t, j.path+FlushingSuffix, j.path+RejectedSuffix, j.path+IncompleteSuffix, j.path+DeliveredSuffix)
	if got := readBytes(t, j.path); !bytes.Equal(got, want) {
		t.Errorf("journal = %d bytes, want %d unchanged", len(got), len(want))
	}
}

func TestEventOnlyJournalIsRetiredOnCleanClose(t *testing.T) {
	cases := map[string]exchange{
		"upstream reads to our close": takeAndClose,
		// sudo_logsrvd closes as soon as it has read the ExitMessage.
		"upstream closes on the exit": func(proc protocol.Processor, _ net.Conn) {
			for {
				msg, err := proc.ReadClientMessage()
				if err != nil || msg.GetExitMsg() != nil {
					return
				}
			}
		},
		"upstream sends something harmless first": takeThenReply(
			&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}},
			commitPointMsg(time.Second),
		),
	}
	for name, handle := range cases {
		t.Run(name, func(t *testing.T) {
			j, _ := eventSession(t)
			addr := startExchangeUpstream(t, nil, handle)

			if err := flushParked(t, j, durabilityConfig(addr)); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix, j.path+IncompleteSuffix)
		})
	}
}

func TestRefusedEventOnlyJournalIsParkedAsRejected(t *testing.T) {
	cases := map[string]exchange{
		"error at once":            refuseAtOnce(errorReply("disk full")),
		"abort at once":            refuseAtOnce(abortReply("going away")),
		"error after reading":      takeThenReply(errorReply("disk full")),
		"abort after reading":      takeThenReply(abortReply("going away")),
		"error behind other reply": takeThenReply(commitPointMsg(time.Second), errorReply("disk full")),
	}
	for name, handle := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := eventSession(t)
			addr := startExchangeUpstream(t, nil, handle)

			err := flushParked(t, j, durabilityConfig(addr))
			if !errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want ErrUpstreamRejected", err)
			}
			requireParkedAs(t, j.path, RejectedSuffix, data)
		})
	}
}

// Anything but a clean close means the upstream may not have the session.
func TestEventOnlyJournalIsKeptWhenTheCloseIsNotClean(t *testing.T) {
	cases := map[string]exchange{
		"reset":                      reset(t),
		"reply cut inside prefix":    replyBytes([]byte{0, 0}),
		"reply cut after prefix":     replyBytes(binary.BigEndian.AppendUint32(nil, 8)),
		"reply cut inside payload":   replyBytes(append(binary.BigEndian.AppendUint32(nil, 8), 1)),
		"oversized reply":            replyBytes(binary.BigEndian.AppendUint32(nil, protocol.MaxMessageSize+1)),
		"reply that is not protobuf": replyBytes(append(binary.BigEndian.AppendUint32(nil, 2), 0xff, 0xff)),
	}
	for name, handle := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := eventSession(t)
			// The second connection is a healthy upstream.
			addr := startExchangeUpstream(t, nil, handle, takeAndClose)

			err := flushParked(t, j, durabilityConfig(addr))
			if err == nil || errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want a retryable failure", err)
			}
			requireKeptForRetry(t, j, data)

			if err := flushParked(t, j, durabilityConfig(addr)); err != nil {
				t.Fatalf("second attempt: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix)
		})
	}
}

func TestEventOnlyFlushTimesOutOnAnUpstreamThatNeverCloses(t *testing.T) {
	j, data := eventSession(t)
	release := make(chan struct{})
	addr := startExchangeUpstream(t, nil, neverClose(release))
	t.Cleanup(func() { close(release) }) // before the upstream's own cleanup

	cfg := durabilityConfig(addr)
	cfg.ResponseTimeout = 200 * time.Millisecond
	err := flushParked(t, j, cfg)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("flush = %v, want a timeout", err)
	}
	requireKeptForRetry(t, j, data)
}

// An upstream cannot hold the flush open by trickling replies either.
func TestEventOnlyFlushTimeoutIsNotExtendedByReplies(t *testing.T) {
	j, data := eventSession(t)
	addr := startExchangeUpstream(t, nil, func(proc protocol.Processor, _ net.Conn) {
		drain(proc)
		for proc.WriteServerMessage(commitPointMsg(time.Second)) == nil {
			time.Sleep(20 * time.Millisecond) // paces the replies
		}
	})

	cfg := durabilityConfig(addr)
	cfg.ResponseTimeout = 200 * time.Millisecond
	if err := flushParked(t, j, cfg); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("flush = %v, want a timeout", err)
	}
	requireKeptForRetry(t, j, data)
}

func TestEventOnlyFlushStopsWaitingOnShutdown(t *testing.T) {
	j, data := eventSession(t)
	release, read := make(chan struct{}), make(chan struct{})
	addr := startExchangeUpstream(t, nil, func(proc protocol.Processor, _ net.Conn) {
		drain(proc)
		close(read)
		<-release
	})
	t.Cleanup(func() { close(release) })

	cfg := durabilityConfig(addr)
	cfg.RelayCacheDirectory = j.dir
	cfg.ResponseTimeout = time.Minute
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- FlushOrphanedFile(ctx, j.path, cfg) }()

	<-read
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("flush = %v, want context.Canceled", err)
		}
	case <-time.After(secWait):
		t.Fatal("flush still waiting after its context was cancelled")
	}
	requireKeptForRetry(t, j, data)
}

func TestEventOnlyDeliveryOverTLS(t *testing.T) {
	f := newMTLSFixture(t)
	cert, err := tls.LoadX509KeyPair(f.srvCert, f.srvKey)
	if err != nil {
		t.Fatalf("load upstream key pair: %v", err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	tlsCfg := func(addr, version string) *config.RelayConfig {
		cfg := durabilityConfig(addr)
		cfg.UseTLS, cfg.TLSCACertFile, cfg.TLSMinVersion = true, f.caPath, version
		return cfg
	}
	for _, version := range []string{"1.2", "1.3"} {
		t.Run(version+" clean close", func(t *testing.T) {
			j, _ := eventSession(t)
			addr := startExchangeUpstream(t, serverTLS, takeAndClose)
			if err := flushParked(t, j, tlsCfg(addr, version)); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix)
		})
		t.Run(version+" error", func(t *testing.T) {
			j, data := eventSession(t)
			addr := startExchangeUpstream(t, serverTLS, takeThenReply(errorReply("disk full")))
			if err := flushParked(t, j, tlsCfg(addr, version)); !errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want ErrUpstreamRejected", err)
			}
			requireParkedAs(t, j.path, RejectedSuffix, data)
		})
		// A bare TCP FIN is all it takes to forge a close from off the TLS
		// session, so only the upstream's close_notify counts.
		t.Run(version+" closed without close_notify", func(t *testing.T) {
			j, data := eventSession(t)
			addr := startExchangeUpstream(t, serverTLS, func(proc protocol.Processor, conn net.Conn) {
				drain(proc)
				_ = tcpUnder(t, conn).Close()
			})
			if err := flushParked(t, j, tlsCfg(addr, version)); err == nil {
				t.Error("flush succeeded on a close the upstream did not authenticate")
			}
			requireKeptForRetry(t, j, data)
		})
		t.Run(version+" reset", func(t *testing.T) {
			j, data := eventSession(t)
			addr := startExchangeUpstream(t, serverTLS, reset(t))
			if err := flushParked(t, j, tlsCfg(addr, version)); err == nil {
				t.Error("flush succeeded over a reset connection")
			}
			requireKeptForRetry(t, j, data)
		})
	}
}

// A torn event-only journal is parked, but not before the upstream has answered
// for the records that were sent.
func TestTornEventOnlyJournalStillHearsTheUpstream(t *testing.T) {
	for name, c := range map[string]struct {
		handle exchange
		suffix string
	}{
		"refused": {takeThenReply(errorReply("disk full")), RejectedSuffix},
		"reset":   {reset(t), ""},
	} {
		t.Run(name, func(t *testing.T) {
			j, data := tornJournal(t, []byte{0, 0}, eventOnlyAccept())
			addr := startExchangeUpstream(t, nil, c.handle)
			if err := flushParked(t, j, durabilityConfig(addr)); err == nil {
				t.Fatal("flush succeeded")
			}
			if c.suffix == "" {
				requireKeptForRetry(t, j, data)
			} else {
				requireParkedAs(t, j.path, c.suffix, data)
			}
		})
	}
}

// The same answers reach a live session's own runner: a refusal parks the
// journal, and a lost connection is retried until a clean one.
func TestEventOnlySessionRunnerActsOnTheUpstreamAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		exchanges []exchange
		parked    bool
	}{
		"refused":              {[]exchange{takeThenReply(errorReply("disk full"))}, true},
		"reset, then accepted": {[]exchange{reset(t), takeAndClose}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := durabilityConfig(startExchangeUpstream(t, nil, c.exchanges...))
			cfg.RelayCacheDirectory = t.TempDir()
			cfg.ReconnectAttempts = -1
			cfg.MaxReconnectInterval = 100 * time.Millisecond

			s, err := NewSession(t.Context(), uuid.NewV4(), eventOnlyAccept().GetAcceptMsg(), cfg, nil)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := s.HandleClientMessage(exitMsg()); err != nil {
				t.Fatalf("exit: %v", err)
			}
			journal := readBytes(t, s.cacheFileName)
			finish(t, s)

			if c.parked {
				requireParkedAs(t, s.cacheFileName, RejectedSuffix, journal)
				return
			}
			requireGone(t, s.cacheFileName, s.cacheFileName+RejectedSuffix)
		})
	}
}

// A processor that Connect did not open cannot be half-closed, so nothing may
// be retired on its say-so.
func TestEventOnlyJournalIsKeptIfTheConnectionCannotBeHalfClosed(t *testing.T) {
	j, data := eventSession(t)
	proc := protocol.NewProcessor(bytes.NewReader(nil), io.Discard)
	if err := flushFile(t.Context(), proc, j.path, durabilityConfig("unused")); err == nil {
		t.Error("flushFile retired a journal without hearing from the upstream")
	}
	requireKeptForRetry(t, j, data)
}
