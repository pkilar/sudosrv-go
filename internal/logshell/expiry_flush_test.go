// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/expiry_flush_test.go
package logshell

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// commitGate is a log server that takes one session and does not commit it until
// it is told to.
type commitGate struct {
	addr string
	// closing is closed when the ExitMessage has arrived, and release lets the
	// server acknowledge it.
	closing, release chan struct{}

	mu       sync.Mutex
	received []string
}

func newCommitGate(t *testing.T) *commitGate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &commitGate{addr: ln.Addr().String(), closing: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		g.serve(protocol.NewProcessorWithCloser(conn, conn, conn), quit)
	}()
	t.Cleanup(func() {
		close(quit)
		_ = ln.Close()
		<-done
	})
	return g
}

func (g *commitGate) serve(p protocol.Processor, quit <-chan struct{}) {
	expectAck := false
	for {
		msg, err := p.ReadClientMessage()
		if err != nil {
			return
		}
		var reply *pb.ServerMessage
		var kind string
		switch m := msg.Type.(type) {
		case *pb.ClientMessage_HelloMsg:
			reply = &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "gate"}}}
		case *pb.ClientMessage_AcceptMsg:
			kind = "accept"
			if expectAck = m.AcceptMsg.GetExpectIobufs(); expectAck {
				reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "gate"}}
			}
		case *pb.ClientMessage_StdoutBuf:
			kind = string(m.StdoutBuf.GetData())
		case *pb.ClientMessage_ExitMsg:
			g.note("exit")
			close(g.closing)
			select {
			case <-g.release:
			case <-quit:
				return
			}
			if expectAck {
				_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
					CommitPoint: &pb.TimeSpec{TvSec: 1 << 20}}})
			}
			return
		}
		if kind != "" {
			g.note(kind)
		}
		if reply != nil {
			if err := p.WriteServerMessage(reply); err != nil {
				return
			}
		}
	}
}

func (g *commitGate) note(kind string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.received = append(g.received, kind)
}

func (g *commitGate) got() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.received)
}

// expiringSoon is the context of a session whose certificate runs out in a
// moment: the recorder's own, with its real deadline.
func expiringSoon(t *testing.T) context.Context {
	t.Helper()
	// The recording context outlives the certificate by five seconds.
	spec := RunSpec{Lease: NewSessionLease(time.Now().Add(-3 * time.Second))}
	ctx, cancel := spec.recordingContext(t.Context())
	t.Cleanup(cancel)
	return ctx
}

// Certificate expiry ends the shell. The record of the session it ended is still
// closed and delivered, whenever the deadline passes while that is under way.
func TestCertificateExpiryDoesNotCancelTheFinalFlush(t *testing.T) {
	for name, tc := range map[string]struct {
		journalled, io bool
		// whileCommitting: the deadline passes while the server has the whole
		// session and has not yet committed it, rather than before the record
		// is closed.
		whileCommitting bool
	}{
		"journal, expired before the exit":            {journalled: true, io: true},
		"journal, expired during delivery":            {journalled: true, io: true, whileCommitting: true},
		"event journal, expired before the exit":      {journalled: true},
		"stream, expired before the exit":             {io: true},
		"stream, expired while the server committed":  {io: true, whileCommitting: true},
		"event stream, expired before the exit":       {},
		"event stream, expired while the server read": {whileCommitting: true},
	} {
		t.Run(name, func(t *testing.T) {
			alerts := captureAlerts(t, nil)
			gate := newCommitGate(t)
			cfg := testConfig(gate.addr)
			if tc.journalled {
				cfg.Server.JournalDirectory = t.TempDir()
			}
			ctx := expiringSoon(t)
			meta := CollectMeta("", WinSize{}, "/bin/sh", []string{"sh"})
			start := StartRecorder
			if !tc.io {
				start = func(ctx context.Context, cfg *Config, meta SessionMeta) (*Recorder, error) {
					return StartEventRecorder(ctx, cfg, meta, false)
				}
			}
			rec, err := start(ctx, cfg, meta)
			if err != nil {
				t.Fatalf("starting the record: %v", err)
			}
			defer func() { _ = rec.Close() }()

			want := []string{"accept", "exit"}
			if tc.io {
				if err := rec.Stream("stdout", []byte("last words")); err != nil {
					t.Fatalf("recording output: %v", err)
				}
				want = []string{"accept", "last words", "exit"}
			}
			if !tc.whileCommitting {
				<-ctx.Done()
				close(gate.release)
			}
			finished := make(chan error, 1)
			go func() { finished <- rec.Exit(ctx, 0, "", false) }()
			if tc.whileCommitting {
				select {
				case <-gate.closing:
				case err := <-finished:
					t.Fatalf("Exit = %v before the server had the exit", err)
				}
				<-ctx.Done()
				close(gate.release)
			}

			if err := <-finished; err != nil {
				t.Errorf("Exit: %v", err)
			}
			if got := gate.got(); !slices.Equal(got, want) {
				t.Errorf("the server received %q, want %q", got, want)
			}
			if tc.journalled {
				if left := journalFiles(t, cfg.Server.JournalDirectory); len(left) != 0 {
					t.Errorf("left in the spool: %q", left)
				}
			}
			if got := alerts.all(); len(got) != 0 {
				t.Errorf("alerts = %q, want none", got)
			}
		})
	}
}
