// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/captured_stream_test.go
package logshell

import (
	"bytes"
	"net"
	"os"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// streamServer is a log server that keeps what a session with no terminal
// records, which mockServer does not: the stdin, stdout and stderr buffers.
type streamServer struct {
	addr string
	ln   net.Listener
	done chan struct{}
	seen chan struct{} // closed once the ExitMessage has been read

	mu      sync.Mutex
	accept  *pb.AcceptMessage
	exit    *pb.ExitMessage
	streams map[string]*bytes.Buffer
}

func newStreamServer(t *testing.T) *streamServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &streamServer{
		addr: ln.Addr().String(), ln: ln,
		done: make(chan struct{}), seen: make(chan struct{}),
		streams: map[string]*bytes.Buffer{"stdin": {}, "stdout": {}, "stderr": {}},
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close(); <-s.done })
	return s
}

func (s *streamServer) serve() {
	defer close(s.done)
	conn, err := s.ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	proc := protocol.NewProcessorWithCloser(conn, conn, conn)
	for {
		msg, err := proc.ReadClientMessage()
		if err != nil {
			return
		}
		var reply *pb.ServerMessage
		s.mu.Lock()
		switch m := msg.Type.(type) {
		case *pb.ClientMessage_HelloMsg:
			reply = &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "streams"}}}
		case *pb.ClientMessage_AcceptMsg:
			s.accept = m.AcceptMsg
			if m.AcceptMsg.GetExpectIobufs() {
				reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "streams-log-id"}}
			}
		case *pb.ClientMessage_StdinBuf:
			s.streams["stdin"].Write(m.StdinBuf.GetData())
		case *pb.ClientMessage_StdoutBuf:
			s.streams["stdout"].Write(m.StdoutBuf.GetData())
		case *pb.ClientMessage_StderrBuf:
			s.streams["stderr"].Write(m.StderrBuf.GetData())
		case *pb.ClientMessage_ExitMsg:
			s.exit = m.ExitMsg
			close(s.seen)
			if s.accept.GetExpectIobufs() {
				reply = &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
					CommitPoint: &pb.TimeSpec{TvSec: 1 << 20}}}
			}
		}
		s.mu.Unlock()
		if reply != nil && proc.WriteServerMessage(reply) != nil {
			return
		}
	}
}

func (s *streamServer) stream(name string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.streams[name].Bytes())
}

func (s *streamServer) exitMessage(t *testing.T) *pb.ExitMessage {
	t.Helper()
	select {
	case <-s.seen:
	case <-t.Context().Done():
		t.Fatal("the server never received an ExitMessage")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// streamConfig captures the three streams of a session with no terminal.
func streamConfig(addr string) *Config {
	cfg := DefaultConfig()
	cfg.Server.LogServers = []string{addr}
	cfg.LogStdin, cfg.LogStdout, cfg.LogStderr = new(true), new(true), new(true)
	return cfg
}

// socketPair is the shape sshd gives a session with no terminal by default: one
// end of a socket pair per stream, and the same end for stdin and stdout.
func socketPair(t *testing.T) (session, client *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	session = os.NewFile(uintptr(fds[0]), "session")
	client = os.NewFile(uintptr(fds[1]), "client")
	t.Cleanup(func() { _ = session.Close(); _ = client.Close() })
	return session, client
}

func devNull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}
