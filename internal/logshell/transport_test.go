package logshell

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// scriptedServer greets every connection and then does what script says with
// it. n counts connections from zero.
type scriptedServer struct {
	addr    string
	mu      sync.Mutex
	conns   int
	got     [][]*pb.ClientMessage
	release chan struct{}
}

func newScriptedServer(t *testing.T, script func(n int, s *scriptedServer, p protocol.Processor, c net.Conn)) *scriptedServer {
	t.Helper()
	return newHookedServer(t, nil, script)
}

// newHookedServer is newScriptedServer with beforeHello run once a connection
// has its ClientHello, which for a delivery is after the journal was validated
// and before any of it is sent.
func newHookedServer(t *testing.T, beforeHello func(n int, s *scriptedServer), script func(n int, s *scriptedServer, p protocol.Processor, c net.Conn)) *scriptedServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &scriptedServer{addr: ln.Addr().String(), release: make(chan struct{})}
	var wg sync.WaitGroup
	var open []net.Conn
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			n := s.conns
			s.conns++
			s.got = append(s.got, nil)
			open = append(open, c)
			s.mu.Unlock()
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				p := protocol.NewProcessor(c, c)
				if _, err := p.ReadClientMessage(); err != nil {
					return
				}
				if beforeHello != nil {
					beforeHello(n, s)
				}
				if err := p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "scripted"}}}); err != nil {
					return
				}
				script(n, s, p, c)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		close(s.release)
		s.mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		s.mu.Unlock()
		wg.Wait()
	})
	return s
}

// read takes one message and remembers it.
func (s *scriptedServer) read(n int, p protocol.Processor) (*pb.ClientMessage, error) {
	msg, err := p.ReadClientMessage()
	if err == nil {
		s.mu.Lock()
		s.got[n] = append(s.got[n], msg)
		s.mu.Unlock()
	}
	return msg, err
}

// drain reads until the client ends its side.
func (s *scriptedServer) drain(n int, p protocol.Processor) {
	for {
		if _, err := s.read(n, p); err != nil {
			return
		}
	}
}

func (s *scriptedServer) received(n int) []*pb.ClientMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n >= len(s.got) {
		return nil
	}
	return slices.Clone(s.got[n])
}

func errorReply(reason string) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: reason}}
}

// takes reads the whole exchange and closes, as a server that stored it does.
func takes(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) }

// answers replies to the first message with reply, then reads what is left.
func answers(reply *pb.ServerMessage) func(int, *scriptedServer, protocol.Processor, net.Conn) {
	return func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
		if _, err := s.read(n, p); err != nil {
			return
		}
		if err := p.WriteServerMessage(reply); err != nil {
			return
		}
		s.drain(n, p)
	}
}

func transportConfig(addrs ...string) *Config {
	cfg := testConfig(addrs[0])
	cfg.Server.LogServers = addrs
	cfg.Server.ResponseTimeout = 500 * time.Millisecond
	return cfg
}

func transportMeta() SessionMeta {
	return CollectMeta("/dev/pts/9", WinSize{}, "/bin/sh", []string{"sh"})
}

func eventAccept() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{InfoMsgs: ownSubmitter()}}}
}

// A server that stops reading must cost a session one response timeout, not
// hold it for ever.
func TestStalledServerIsARecordingFailure(t *testing.T) {
	stalled := make(chan struct{})
	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
		if _, err := s.read(n, p); err != nil {
			return
		}
		_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
		select {
		case <-stalled:
		case <-s.release:
		}
	})

	rec, err := StartRecorder(t.Context(), transportConfig(srv.addr), transportMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	// Runs before Close, which would otherwise wait on a write that never ends.
	defer close(stalled)

	done := make(chan error, 1)
	go func() {
		chunk := make([]byte, relayBufSize)
		var sendErr error
		for range 4000 {
			if sendErr = rec.TTYOut(chunk); sendErr != nil {
				break
			}
		}
		exitErr := rec.Exit(context.Background(), 0, "", false)
		done <- errors.Join(sendErr, exitErr)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a session the server stopped reading was reported as recorded")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("writes to a stalled server never returned")
	}
	select {
	case <-rec.Failed():
	default:
		t.Error("the stall did not reach the recording failure policy")
	}
}

// A server that is shutting down has refused nothing: the next one is asked.
func TestShutdownAtAcceptMovesToAnotherServer(t *testing.T) {
	leaving := newScriptedServer(t, answers(errorReply(logsrvclient.ShutdownReason)))
	healthy := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
		if _, err := s.read(n, p); err != nil {
			return
		}
		_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "second"}})
		s.drain(n, p)
	})

	rec, err := StartRecorder(t.Context(), transportConfig(leaving.addr, healthy.addr), transportMeta())
	if err != nil {
		t.Fatalf("a shutting down first server stopped the recording: %v", err)
	}
	defer func() { _ = rec.Close() }()
	if rec.LogID() != "second" {
		t.Errorf("log id = %q, want the second server's", rec.LogID())
	}
}

func TestShutdownAtAcceptIsNotARefusal(t *testing.T) {
	leaving := newScriptedServer(t, answers(errorReply(logsrvclient.ShutdownReason)))
	_, err := StartRecorder(t.Context(), transportConfig(leaving.addr), transportMeta())
	if !errors.Is(err, logsrvclient.ErrServerShuttingDown) || errors.Is(err, logsrvclient.ErrUpstreamRejected) {
		t.Fatalf("error = %v, want a retryable shutdown", err)
	}
}

// The one server there is gets asked once more, for a restart that is quick.
func TestShutdownAtAcceptIsRetriedOnTheSameServer(t *testing.T) {
	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
		if _, err := s.read(n, p); err != nil {
			return
		}
		reply := errorReply(logsrvclient.ShutdownReason)
		if n > 0 {
			reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "restarted"}}
		}
		_ = p.WriteServerMessage(reply)
		s.drain(n, p)
	})
	rec, err := StartRecorder(t.Context(), transportConfig(srv.addr), transportMeta())
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.Close()
}

// An event-only session streamed without a journal learns that it was refused.
func TestStreamedEventOnlySessionReportsARefusal(t *testing.T) {
	srv := newScriptedServer(t, answers(errorReply("cannot create session")))
	rec, err := StartEventRecorder(t.Context(), transportConfig(srv.addr), transportMeta(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	if err := rec.Exit(t.Context(), 0, "", false); !errors.Is(err, logsrvclient.ErrUpstreamRejected) {
		t.Fatalf("Exit = %v, want the server's refusal", err)
	}
}

func TestStreamedEventOnlySessionIsSentAgainAfterAShutdown(t *testing.T) {
	leaving := newScriptedServer(t, answers(errorReply(logsrvclient.ShutdownReason)))
	healthy := newScriptedServer(t, takes)
	rec, err := StartEventRecorder(t.Context(), transportConfig(leaving.addr, healthy.addr), transportMeta(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	if err := rec.Exit(t.Context(), 7, "", false); err != nil {
		t.Fatalf("Exit = %v", err)
	}
	got := healthy.received(0)
	if len(got) != 2 || got[0].GetAcceptMsg() == nil || got[1].GetExitMsg().GetExitValue() != 7 {
		t.Fatalf("the second server received %v, want the accept and the exit", got)
	}
}

// An event-only journal is the record until the server has taken it.
func TestEventOnlyJournalIsRemovedOnlyWhenTheServerTookIt(t *testing.T) {
	reset := func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
		_, _ = s.read(n, p)
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0) // close with a reset
		}
		_ = c.Close()
	}
	for _, tc := range []struct {
		name   string
		script func(int, *scriptedServer, protocol.Processor, net.Conn)
		suffix string // "-" when the journal is to be gone
		want   error
	}{
		{"taken", takes, "-", nil},
		{"error reply", answers(errorReply("cannot create session")), journalRejected, logsrvclient.ErrUpstreamRejected},
		{"abort reply", answers(&pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: "no"}}), journalRejected, logsrvclient.ErrUpstreamRejected},
		{"shutting down", answers(errorReply(logsrvclient.ShutdownReason)), "", logsrvclient.ErrServerShuttingDown},
		{"reset", reset, journalIndeterminate, ErrJournalIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newScriptedServer(t, tc.script)
			dir := t.TempDir()
			path := writeJournal(t, dir, framed(t, eventAccept(), exitMsg()))
			err := FlushJournal(t.Context(), path, transportConfig(srv.addr))
			if !errors.Is(err, tc.want) {
				t.Errorf("FlushJournal = %v, want %v", err, tc.want)
			}
			if tc.suffix == "-" {
				if left := journalFiles(t, dir); len(left) != 0 {
					t.Errorf("the delivered journal was left behind: %v", left)
				}
				return
			}
			if _, err := os.Stat(path + tc.suffix); err != nil {
				t.Errorf("the journal was not kept as %q: %v; spool holds %v", tc.suffix, err, journalFiles(t, dir))
			}
		})
	}
}

// The zeros a crash leaves where blocks were allocated and not written read as
// empty records, which are damage and not part of the session.
func TestJournalWithARecordHoldingNoMessageIsDamaged(t *testing.T) {
	zeros := make([]byte, 64)
	for name, data := range map[string][]byte{
		"zero tail after the exit":   append(framed(t, eventAccept(), exitMsg()), zeros...),
		"zero tail after the accept": append(framed(t, eventAccept()), zeros...),
		"one empty record":           append(framed(t, eventAccept()), 0, 0, 0, 0),
		"a message of no known type": append(framed(t, eventAccept()), 0, 0, 0, 3, 0xa2, 0x06, 0x00),
	} {
		t.Run(name, func(t *testing.T) {
			srv := newScriptedServer(t, takes)
			dir := t.TempDir()
			path := writeJournal(t, dir, data)
			if err := FlushJournal(t.Context(), path, transportConfig(srv.addr)); !errors.Is(err, ErrJournalCorrupt) {
				t.Errorf("FlushJournal = %v, want ErrJournalCorrupt", err)
			}
			if _, err := os.Stat(path + journalCorrupt); err != nil {
				t.Errorf("the damaged journal was not kept: %v; spool holds %v", err, journalFiles(t, dir))
			}
			if got := srv.received(0); len(got) != 0 {
				t.Errorf("a damaged journal was partly sent: %v", got)
			}
		})
	}
}

// scriptedWrites fails the writes it is told to and counts the rest.
type scriptedWrites struct {
	protocol.Processor
	errs  []error
	calls int
}

func (w *scriptedWrites) WriteClientMessageContext(context.Context, *pb.ClientMessage) error {
	var err error
	if w.calls < len(w.errs) {
		err = w.errs[w.calls]
	}
	w.calls++
	return err
}

// A write that failed part way leaves the stream in the middle of a message, so
// anything after it would be read as part of that message. A message that could
// not be encoded was never written.
func TestNothingFollowsAFailedWriteOnTheStream(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		after int // writes reaching the connection for two sends
	}{
		{"timeout", context.DeadlineExceeded, 1},
		{"broken pipe", &net.OpError{Op: "write", Err: syscall.EPIPE}, 1},
		{"cancelled", context.Canceled, 1},
		{"unencodable", errors.New("failed to marshal message"), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &scriptedWrites{errs: []error{tc.err}}
			s := &streamSink{proc: w, cfg: logsrvclient.Config{}, expectAck: true}
			if err := s.Send(exitMsg()); !errors.Is(err, tc.err) {
				t.Fatalf("first Send = %v", err)
			}
			second := s.Send(exitMsg())
			if w.calls != tc.after {
				t.Errorf("%d writes reached the connection, want %d", w.calls, tc.after)
			}
			if (second != nil) != (tc.after == 1) {
				t.Errorf("second Send = %v", second)
			}
		})
	}
}
