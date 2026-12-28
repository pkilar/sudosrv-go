// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// shutdownModes are the ways a session can be stored, with fsync_on_commit and
// compression in every combination for a local one.
func shutdownModes() map[string]func(*testing.T) *config.Config {
	modes := commitModes()
	modes["local, fsync, compress"] = func(t *testing.T) *config.Config { return localCommitConfig(t, true, true) }
	return modes
}

// The commit_point of a shutdown never covers the last stored record: it is the
// end of the record before it that took session time, or there is none.
func TestShutdownCommitPointStopsBeforeTheLastStoredRecord(t *testing.T) {
	cases := map[string]struct {
		send []*pb.ClientMessage
		want int32 // 0 for none
	}{
		"output":                 {[]*pb.ClientMessage{bufferOf("ttyout", 2), bufferOf("ttyout", 4)}, 3},
		"a window size change":   {[]*pb.ClientMessage{bufferOf("ttyout", 2), winsizeOf(&pb.TimeSpec{TvNsec: 4000}, 24, 80)}, 3},
		"a suspend":              {[]*pb.ClientMessage{bufferOf("ttyout", 2), suspendOf(&pb.TimeSpec{TvNsec: 4000}, "TSTP")}, 3},
		"a new stream file":      {[]*pb.ClientMessage{bufferOf("ttyout", 2), bufferOf("stdin", 4)}, 3},
		"records without time":   {[]*pb.ClientMessage{bufferOf("ttyout", 2), bufferOf("ttyout", 4), bufferOf("ttyout", 0), bufferOf("stdout", 0)}, 3},
		"one record since":       {[]*pb.ClientMessage{bufferOf("ttyout", 2)}, 0},
		"only records at a time": {[]*pb.ClientMessage{bufferOf("ttyout", 0), bufferOf("ttyout", 0)}, 0},
	}
	for mode, newConfig := range shutdownModes() {
		for name, tc := range cases {
			t.Run(mode+"/"+name, func(t *testing.T) {
				lh, shutDown := shutDownable(t, newConfig(t), nil)
				startRecording(t, lh)
				for _, msg := range tc.send {
					lh.send(t, msg)
				}
				// The byte this writes stands for the start of an
				// ExitMessage that is still on its way.
				handled(t, lh)

				shutDown()
				if tc.want > 0 {
					requireCommit(t, lh, tc.want)
				}
				requireShutdownNotice(t, lh)
			})
		}
	}
}

// A client resumes from the commit_point of a shutdown and sends the rest
// again. A local session then holds each record once.
func TestShutdownCommitPointIsAResumePoint(t *testing.T) {
	for _, fsync := range []bool{false, true} {
		name := "local"
		if fsync {
			name += ", fsync"
		}
		t.Run(name, func(t *testing.T) {
			cfg := localCommitConfig(t, fsync, false)
			logID := shutDownAfter(t, cfg, 3, bufferOf("ttyout", 2), bufferOf("ttyout", 0), bufferOf("ttyout", 4))
			resumeAndExit(t, cfg, logID, 3, 7, bufferOf("ttyout", 0), bufferOf("ttyout", 4))

			dirs, err := filepath.Glob(filepath.Join(cfg.LocalStorage.LogDirectory, "alice", "*", "*", "*"))
			if err != nil || len(dirs) != 1 {
				t.Fatalf("session directories = %v, %v; want one", dirs, err)
			}
			output, err := os.ReadFile(filepath.Join(dirs[0], "ttyout"))
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if want := strings.Repeat("data\n", 4); string(output) != want {
				t.Errorf("ttyout = %q, want %q", output, want)
			}
			timing, err := os.ReadFile(filepath.Join(dirs[0], "timing"))
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			const want = "4 0.000001000 5\n4 0.000002000 5\n4 0.000000000 5\n4 0.000004000 5\n"
			if string(timing) != want {
				t.Errorf("timing = %q, want %q", timing, want)
			}
		})
	}
	t.Run("relay", func(t *testing.T) {
		cfg := relayRecordConfig(deadUpstream(t), t.TempDir())
		logID := shutDownAfter(t, cfg, 3, bufferOf("ttyout", 2), bufferOf("ttyout", 4))
		resumeAndExit(t, cfg, logID, 3, 7, bufferOf("ttyout", 4))
	})
}

// shutDownAfter records a session of one buffer and then send, shuts the server
// down, and requires the commit_point to be point microseconds. It returns the
// session's log_id.
func shutDownAfter(t *testing.T, cfg *config.Config, point int32, send ...*pb.ClientMessage) string {
	t.Helper()
	lh, shutDown := shutDownable(t, cfg, nil)
	logID := startRecording(t, lh)
	for _, msg := range send {
		lh.send(t, msg)
	}
	handled(t, lh)

	shutDown()
	requireCommit(t, lh, point)
	requireShutdownNotice(t, lh)
	return logID
}

// resumeAndExit resumes the session at point microseconds, sends the rest and
// the exit, and requires the whole session to be acknowledged, as total.
func resumeAndExit(t *testing.T, cfg *config.Config, logID string, point, total int32, rest ...*pb.ClientMessage) {
	t.Helper()
	lh, _ := shutDownable(t, cfg, nil)
	restart := restartOf(logID)
	restart.GetRestartMsg().ResumePoint = &pb.TimeSpec{TvNsec: point * 1000}
	lh.send(t, restart)
	// Only a local session answers a restart.
	if cfg.Server.Mode == "local" {
		if reply := lh.reply(t); reply.GetLogId() != logID {
			t.Fatalf("restart reply = %v, want the log_id", reply)
		}
	}
	for i, msg := range rest {
		lh.send(t, msg)
		// The first I/O record of a connection is acknowledged at once.
		if i == 0 {
			if reply := lh.reply(t); reply.GetCommitPoint() == nil {
				t.Fatalf("reply = %v, want a commit_point", reply)
			}
		}
	}
	lh.send(t, exitOf(0, ""))
	requireCommit(t, lh, total)
	lh.expectClosed(t)
	lh.expectReturned(t)
}

// The whole exchange is waiting in the server's socket when it shuts down, at
// no particular point of it. Unless the exit is stored, the client must not be
// told of as much as it sent.
func TestShutdownNeverAcknowledgesASessionWhoseExitIsNotStored(t *testing.T) {
	// A commit_point for everything stored fails about one round in 250, with
	// the race detector and without, so this many rounds cannot miss it.
	const rounds = 2000
	const sent = 3 * time.Microsecond

	cfg := localCommitConfig(t, false, false)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var exchange bytes.Buffer
	encoder := protocol.NewProcessor(nil, &exchange)
	for _, msg := range []*pb.ClientMessage{
		bufferOf("ttyout", 1), bufferOf("ttyout", 1), bufferOf("ttyout", 1), exitOf(0, ""),
	} {
		if err := encoder.WriteClientMessage(msg); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}

	wrong := 0
	for range rounds {
		acknowledged := shutdownRound(t, listener, cfg, exchange.Bytes())
		logs, err := filepath.Glob(filepath.Join(cfg.LocalStorage.LogDirectory, "alice", "*", "*", "*", "log.json"))
		if err != nil || len(logs) != 1 {
			t.Fatalf("log.json = %v, %v; want one", logs, err)
		}
		meta, err := os.ReadFile(logs[0])
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if acknowledged >= sent && !bytes.Contains(meta, []byte(`"exit_value"`)) {
			wrong++
		}
		// So that the sessions do not pile up.
		if err := os.RemoveAll(cfg.LocalStorage.LogDirectory); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d sessions were acknowledged for all the client sent without their exit stored", wrong, rounds)
	}
}

// shutdownRound serves one connection, writes exchange to it after the accept,
// shuts the server down a moment later, and returns the last commit_point.
func shutdownRound(t *testing.T, listener net.Listener, cfg *config.Config, exchange []byte) time.Duration {
	t.Helper()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	server, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := client.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	ctx, shutDown := context.WithCancel(t.Context())
	defer shutDown()
	handler := NewHandlerWithContext(ctx, server, cfg, nil)
	var done sync.WaitGroup
	done.Go(handler.Handle)
	defer done.Wait()
	// Runs before the wait, so that a failed round does not hang.
	defer shutDown()

	proc := protocol.NewProcessor(client, client)
	for _, msg := range []*pb.ClientMessage{
		{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "t"}}},
		acceptFrom("alice", true),
	} {
		if err := proc.WriteClientMessage(msg); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := proc.ReadServerMessage(); err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	if _, err := client.Write(exchange); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Not synchronisation: it moves the shutdown about within the exchange.
	time.Sleep(rand.N(400 * time.Microsecond))
	shutDown()

	var last time.Duration
	for {
		reply, err := proc.ReadServerMessage()
		if err != nil {
			// The close, or a reset if the server left something unread.
			return last
		}
		if point := reply.GetCommitPoint(); point != nil {
			last = protocol.DelayDuration(point)
		}
	}
}

// A relay whose upstream shuts down before it has read the ExitMessage keeps
// the session's journal and sends it again.
func TestShutdownLeavesARelayItsJournalWhenTheExitWasNotRead(t *testing.T) {
	upstreamCfg := localCommitConfig(t, false, false)
	upstreamCtx, shutDownUpstream := context.WithCancel(t.Context())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var upstream sync.WaitGroup
	upstream.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			upstream.Go(NewHandlerWithContext(upstreamCtx, conn, upstreamCfg, nil).Handle)
		}
	})
	t.Cleanup(func() {
		shutDownUpstream()
		_ = listener.Close()
		upstream.Wait()
	})
	proxy, retried := holdExit(t, listener.Addr().String(), shutDownUpstream)

	cache := t.TempDir()
	relayCtx, stopRelay := context.WithCancel(t.Context())
	defer stopRelay()
	lh := startHandler(t, relayRecordConfig(proxy, cache), func(h *Handler) { h.ctx = relayCtx })
	failPromptly(t, lh)
	lh.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "t"}}})
	lh.reply(t)
	startRecording(t, lh)
	lh.send(t, bufferOf("ttyout", 2))
	lh.send(t, bufferOf("ttyout", 4))
	lh.send(t, exitOf(7, ""))
	requireCommit(t, lh, 7)
	lh.expectReturned(t)
	session, ok := lh.handler.session.(backgroundSession)
	if !ok {
		t.Fatalf("session = %T, want one with background work", lh.handler.session)
	}
	// The delivery goes on after the connection, until the relay stops.
	defer session.Wait()
	defer stopRelay()

	// A second attempt means the first one has ended without the journal
	// being given up.
	select {
	case <-retried:
	case <-time.After(20 * time.Second):
		t.Error("the relay did not send its journal again")
	}
	journals, err := filepath.Glob(filepath.Join(cache, "*.log*"))
	if err != nil || len(journals) != 1 {
		t.Errorf("journals = %v, %v; want the one of the session", journals, err)
	}
}

// holdExit forwards one connection to upstream, up to its ExitMessage, which it
// keeps: onExit is called instead. The channel is closed at the next connection,
// and no later one is served.
func holdExit(t *testing.T, upstream string, onExit func()) (string, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	retried := make(chan struct{})
	var proxy sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		proxy.Wait()
	})
	proxy.Go(func() {
		for attempt := 1; ; attempt++ {
			down, err := listener.Accept()
			if err != nil {
				return
			}
			if attempt > 1 {
				if attempt == 2 {
					close(retried)
				}
				_ = down.Close()
				continue
			}
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				t.Errorf("dial upstream: %v", err)
				_ = down.Close()
				continue
			}
			proxy.Go(func() {
				_, _ = io.Copy(down, up) // ends when either side is closed
				_ = down.Close()
				_ = up.Close()
			})
			proxy.Go(func() { forwardUntilExit(down, up, onExit) })
		}
	})
	return listener.Addr().String(), retried
}

// forwardUntilExit copies client messages from down to up until the
// ExitMessage, for which it calls onExit instead.
func forwardUntilExit(down io.Reader, up io.Writer, onExit func()) {
	from := protocol.NewProcessor(down, nil)
	to := protocol.NewProcessor(nil, up)
	for {
		msg, err := from.ReadClientMessage()
		if err != nil {
			return
		}
		if msg.GetExitMsg() != nil {
			onExit()
			return
		}
		if err := to.WriteClientMessage(msg); err != nil {
			return
		}
	}
}
