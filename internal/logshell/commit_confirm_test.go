// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/commit_confirm_test.go
package logshell

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// A commit point counts the session's elapsed time, which an ExitMessage adds
// none of. So it shows that the transcript was stored and not that the exit was:
// a server can commit and then shut down or die. Only its closing the connection
// without a refusal says that it has the whole session.

// committingServer takes a session up to its ExitMessage, commits the
// transcript, and then does what end says.
func committingServer(t *testing.T, end func(n int, s *scriptedServer, p protocol.Processor, c net.Conn)) *scriptedServer {
	t.Helper()
	return newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
		for {
			msg, err := s.read(n, p)
			if err != nil {
				return
			}
			switch msg.Type.(type) {
			case *pb.ClientMessage_AcceptMsg:
				err = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "committing"}})
			case *pb.ClientMessage_ExitMsg:
				if p.WriteServerMessage(commits(1<<20)) == nil {
					end(n, s, p, c)
				}
				return
			}
			if err != nil {
				return
			}
		}
	})
}

func saysError(reason string) func(int, *scriptedServer, protocol.Processor, net.Conn) {
	return func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
		if p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: reason}}) == nil {
			s.drain(n, p)
		}
	}
}

// afterCommit are the ways a server can go on once it has committed the
// transcript. suffix is what the journal is then named, "" for one that is put
// back to be sent again, and gone that it is removed.
var afterCommit = map[string]struct {
	end    func(int, *scriptedServer, protocol.Processor, net.Conn)
	suffix string
	gone   bool
	want   error
}{
	"closes": {
		end:  func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) },
		gone: true,
	},
	"says it is shutting down": {end: saysError(logsrvclient.ShutdownReason), want: logsrvclient.ErrServerShuttingDown},
	"cannot store the exit": {
		end: saysError("failed to store the exit"), suffix: journalRejected, want: logsrvclient.ErrUpstreamRejected,
	},
	"resets the connection": {
		end: func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
			// The client ends its side once it has read the commit point.
			s.drain(n, p)
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
		},
		suffix: journalIndeterminate, want: ErrJournalIndeterminate,
	},
	"says no more": {
		end: func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
			s.drain(n, p)
			<-s.release
		},
		suffix: journalIndeterminate, want: ErrJournalIndeterminate,
	},
}

// spoolOf returns the one journal of dir, or "" when it has none.
func spoolOf(t *testing.T, dir string) string {
	t.Helper()
	files := journalFiles(t, dir)
	if len(files) > 1 {
		t.Fatalf("journals = %q", files)
	}
	return strings.Join(files, "")
}

func confirmConfig(addr string) *Config {
	cfg := testConfig(addr)
	cfg.Server.ResponseTimeout = 500 * time.Millisecond
	return cfg
}

func TestDeliveryKeepsAJournalUntilTheServerHasTheExit(t *testing.T) {
	for name, tc := range afterCommit {
		t.Run(name, func(t *testing.T) {
			srv := committingServer(t, tc.end)
			dir := t.TempDir()
			path := writeJournal(t, dir, sessionWithOutput(t))

			started := time.Now()
			err := FlushJournal(t.Context(), path, confirmConfig(srv.addr))

			if waited := time.Since(started); waited > 10*time.Second {
				t.Errorf("took %v", waited)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			switch _, statErr := os.Stat(path + tc.suffix); {
			case tc.gone && spoolOf(t, dir) != "":
				t.Errorf("delivered journal is still there: %s", spoolOf(t, dir))
			case !tc.gone && statErr != nil:
				t.Errorf("journal is %q, want it at %s", spoolOf(t, dir), path+tc.suffix)
			}
		})
	}
}

// The server has read everything by the time it commits, so the wait for it to
// close is one response timeout, however long the session was. A user can be
// waiting to log out.
func TestTheWaitAfterTheCommitPointDoesNotGrowWithTheSession(t *testing.T) {
	srv := committingServer(t, afterCommit["says no more"].end)
	msgs := []*pb.ClientMessage{ioAccept()}
	for range 300 {
		msgs = append(msgs, ttyoutMsg([]byte("x")))
	}
	path := writeJournal(t, t.TempDir(), framed(t, append(msgs, exitMsg())...))

	started := time.Now()
	err := FlushJournal(t.Context(), path, confirmConfig(srv.addr))

	// Waiting as for an unacknowledged session would allow 30s for these.
	if waited := time.Since(started); waited > 10*time.Second {
		t.Errorf("took %v", waited)
	}
	if !errors.Is(err, ErrJournalIndeterminate) {
		t.Errorf("error = %v", err)
	}
}

// The same when the journal is delivered as the session ends.
func TestJournalledSessionIsKeptUntilTheServerHasTheExit(t *testing.T) {
	shortRetries(t)
	for name, tc := range afterCommit {
		t.Run(name, func(t *testing.T) {
			srv := committingServer(t, tc.end)
			cfg := confirmConfig(srv.addr)
			cfg.Server.JournalDirectory = t.TempDir()
			err := recordOneSession(t, cfg)

			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			left := spoolOf(t, cfg.Server.JournalDirectory)
			suffix := tc.suffix
			if suffix == "" {
				suffix = journalUndelivered
			}
			switch {
			case tc.gone && left != "":
				t.Errorf("delivered journal is still there: %s", left)
			case !tc.gone && !strings.HasSuffix(left, JournalSuffix+suffix):
				t.Errorf("journal = %q, want one ending %s", left, suffix)
			}
		})
	}
}

// A streamed session has no journal: the user is told when the server did not
// confirm it.
func TestStreamedSessionIsNotTakenAsStoredOnACommitPointAlone(t *testing.T) {
	for name, tc := range afterCommit {
		t.Run(name, func(t *testing.T) {
			srv := committingServer(t, tc.end)
			err := recordOneSession(t, confirmConfig(srv.addr))

			switch {
			case tc.gone && err != nil:
				t.Errorf("error = %v", err)
			case !tc.gone && err == nil:
				t.Error("reported as recorded")
			case tc.want != nil && !errors.Is(tc.want, ErrJournalIndeterminate) && !errors.Is(err, tc.want):
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

// recordOneSession runs a session with output through a recorder and returns
// how ending it went.
func recordOneSession(t *testing.T, cfg *Config) error {
	t.Helper()
	rec, err := StartRecorder(t.Context(), cfg,
		CollectMeta("/dev/pts/99", WinSize{Rows: 24, Cols: 80}, "/bin/sh", []string{"-sh"}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	if err := rec.TTYOut([]byte("x")); err != nil {
		t.Fatal(err)
	}
	return rec.Exit(t.Context(), 0, "", false)
}
