// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// faultListener hands the accept loop connections that panic while being
// served, on request: once a client has sent poisonMarker, the server's next
// write to that connection panics. By then the handler has a live session, so
// the panic unwinds the real handler with real state to clean up.
type faultListener struct{ net.Listener }

const poisonMarker = "poison-this-connection"

func (l faultListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn}, nil
}

// faultConn is used by one handler goroutine, so armed needs no lock.
type faultConn struct {
	net.Conn
	armed bool
}

func (c *faultConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if bytes.Contains(p[:n], []byte(poisonMarker)) {
		c.armed = true
	}
	return n, err
}

func (c *faultConn) Write(p []byte) (int, error) {
	if c.armed {
		panic("injected connection fault")
	}
	return c.Conn.Write(p)
}

// logCapture is a concurrency-safe sink for the default logger.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	capture := &logCapture{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(capture, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return capture
}

// startFaultServer runs the real accept loop behind a faultListener. stop
// shuts it down and waits for every handler; clients must be closed first.
func startFaultServer(t *testing.T, maxConnections int) (srv *Server, addr string, stop func()) {
	t.Helper()
	cfg := &config.Config{
		Server: config.ServerConfig{Mode: "local", ServerID: "test", MaxConnections: maxConnections},
		LocalStorage: config.LocalStorageConfig{
			LogDirectory: t.TempDir(),
			IologMode:    0o600,
		},
	}
	var err error
	srv, err = NewServer(cfg, "", new(slog.LevelVar))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	wrapped := faultListener{listener}
	srv.waitGroup.Go(func() { srv.acceptLoop(wrapped) })
	stop = sync.OnceFunc(func() {
		srv.cancel()
		if err := listener.Close(); err != nil {
			t.Errorf("listener.Close: %v", err)
		}
		srv.waitGroup.Wait()
	})
	// Registered before any client's cleanup, so it runs after them.
	t.Cleanup(stop)
	return srv, listener.Addr().String(), stop
}

type testClient struct {
	conn net.Conn
	proc protocol.Processor
}

func dialTestClient(t *testing.T, addr string) testClient {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	return testClient{conn: conn, proc: protocol.NewProcessor(conn, conn)}
}

func (c testClient) exchange(t *testing.T, msg *pb.ClientMessage) *pb.ServerMessage {
	t.Helper()
	if err := c.proc.WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage(%T): %v", msg.Type, err)
	}
	reply, err := c.proc.ReadServerMessage()
	if err != nil {
		t.Fatalf("ReadServerMessage after %T: %v", msg.Type, err)
	}
	return reply
}

func ioAccept(command string) *pb.ClientMessage {
	info := func(k, v string) *pb.InfoMessage {
		return &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}}
	}
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime:   &pb.TimeSpec{TvSec: 1700000000},
		ExpectIobufs: true,
		InfoMsgs: []*pb.InfoMessage{
			info("submituser", "alice"), info("submithost", "host"),
			info("runuser", "root"), info("command", command), {Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{command}}}},
		},
	}}}
}

// TestPanicDropsOnlyItsOwnConnection: a panic while serving one connection must
// cost that connection and nothing else. A session already in progress carries
// on, new clients are served, the dead connection's slot and counts are
// returned, and the panic is reported.
func TestPanicDropsOnlyItsOwnConnection(t *testing.T) {
	logs := captureLogs(t)
	panicsBefore := metrics.Global.GetConnectionPanics()
	activeConnsBefore := metrics.Global.GetActiveConnections()
	activeSessionsBefore := metrics.Global.GetActiveSessions()

	// Two slots: the healthy session holds one, so the client that connects
	// after the panic only gets in if the panicked one gave its slot back.
	srv, addr, stop := startFaultServer(t, 2)

	healthy := dialTestClient(t, addr)
	if reply := healthy.exchange(t, ioAccept("/bin/sh")); reply.GetLogId() == "" {
		t.Fatalf("healthy accept reply = %v, want a log_id", reply)
	}

	for i := range 3 {
		victim := dialTestClient(t, addr)
		if err := victim.proc.WriteClientMessage(ioAccept("/bin/" + poisonMarker)); err != nil {
			t.Fatalf("WriteClientMessage: %v", err)
		}
		if reply, err := victim.proc.ReadServerMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("victim %d: got reply %v, err %v; want the connection closed", i, reply, err)
		}
		// The slot is released just after the close the victim observed.
		waitForSlots(t, srv, 1)
	}

	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
		RunTime: &pb.TimeSpec{TvSec: 1},
	}}}
	buffer := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("still here\n"),
	}}}
	if err := healthy.proc.WriteClientMessage(buffer); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	if reply := healthy.exchange(t, exit); reply.GetCommitPoint() == nil {
		t.Fatalf("healthy session's final reply = %v, want a commit_point", reply)
	}

	late := dialTestClient(t, addr)
	if reply := late.exchange(t, ioAccept("/bin/true")); reply.GetLogId() == "" {
		t.Fatalf("accept after the panics = %v, want a log_id", reply)
	}
	for _, c := range []testClient{healthy, late} {
		if err := c.conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	// Counters settle once every handler goroutine has finished.
	stop()

	if got := metrics.Global.GetConnectionPanics() - panicsBefore; got != 3 {
		t.Errorf("connection_panics moved by %d, want 3", got)
	}
	if got := metrics.Global.GetActiveSessions(); got != activeSessionsBefore {
		t.Errorf("active sessions = %d, want %d", got, activeSessionsBefore)
	}
	if n := srv.registry.Len(); n != 0 {
		t.Errorf("registry holds %d sessions, want 0", n)
	}
	if got := metrics.Global.GetActiveConnections(); got != activeConnsBefore {
		t.Errorf("active connections = %d, want %d", got, activeConnsBefore)
	}
	out := logs.String()
	for _, want := range []string{
		"level=ERROR", "Recovered from panic", "injected connection fault",
		"remote_addr=127.0.0.1:", "stack=", "faultConn",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("panic log lacks %q:\n%s", want, out)
		}
	}
}

// waitForSlots waits until the server holds exactly n connection slots, filling
// the remaining ones to prove they were released.
func waitForSlots(t *testing.T, srv *Server, n int) {
	t.Helper()
	free := cap(srv.connSem) - n
	for range free {
		select {
		case srv.connSem <- struct{}{}:
		case <-time.After(10 * time.Second):
			t.Fatalf("connection slots were not released: %d still held, want %d", len(srv.connSem), n)
		}
	}
	for range free {
		<-srv.connSem
	}
}
