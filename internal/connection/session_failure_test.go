// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	"sudosrv/internal/sessions"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// liveHandler is a Handler serving one end of a pipe, with the client end and
// whatever Handle panicked with.
type liveHandler struct {
	conn     net.Conn
	client   protocol.Processor
	handler  *Handler
	registry *sessions.Registry
	// done receives the value recovered from Handle, nil if it returned. A
	// panicked connection is closed, as the server does.
	done chan any
}

// startHandler runs a real Handler. prepare, if not nil, may replace session
// factories before the message loop starts.
func startHandler(t *testing.T, cfg *config.Config, prepare func(*Handler)) *liveHandler {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	registry := sessions.NewRegistry()
	ctx, cancel := context.WithCancel(t.Context())
	h := NewHandlerWithContext(ctx, serverConn, cfg, registry)
	if prepare != nil {
		prepare(h)
	}
	lh := &liveHandler{
		conn:     clientConn,
		client:   protocol.NewProcessor(clientConn, clientConn),
		handler:  h,
		registry: registry,
		done:     make(chan any, 1),
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		defer func() {
			r := recover()
			if r != nil {
				_ = serverConn.Close()
			}
			lh.done <- r
		}()
		h.Handle()
	}()
	t.Cleanup(func() {
		cancel()
		_ = clientConn.Close()
		<-exited
		_ = serverConn.Close()
	})
	return lh
}

func (lh *liveHandler) send(t *testing.T, msg *pb.ClientMessage) {
	t.Helper()
	if err := lh.client.WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage(%T): %v", msg.Type, err)
	}
}

func (lh *liveHandler) reply(t *testing.T) *pb.ServerMessage {
	t.Helper()
	msg, err := lh.client.ReadServerMessage()
	if err != nil {
		t.Fatalf("ReadServerMessage: %v", err)
	}
	return msg
}

func (lh *liveHandler) expectClosed(t *testing.T) {
	t.Helper()
	msg, err := lh.client.ReadServerMessage()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("after the last reply: got message %v, err %v; want EOF", msg, err)
	}
}

// expectReturned waits for Handle to finish and fails if it panicked.
func (lh *liveHandler) expectReturned(t *testing.T) {
	t.Helper()
	if r := <-lh.done; r != nil {
		t.Fatalf("Handle panicked: %v", r)
	}
}

type sessionCounts struct{ total, active int64 }

func countSessions() sessionCounts {
	return sessionCounts{metrics.Global.GetTotalSessions(), metrics.Global.GetActiveSessions()}
}

func acceptFrom(submitUser string, expectIobufs bool) *pb.ClientMessage {
	info := func(k, v string) *pb.InfoMessage {
		return &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}}
	}
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime:   &pb.TimeSpec{TvSec: 1700000000},
		ExpectIobufs: expectIobufs,
		InfoMsgs: []*pb.InfoMessage{
			info("submituser", submitUser), info("submithost", "host"),
			info("runuser", "root"), info("command", "/bin/sh"),
		},
	}}}
}

func restartOf(logID string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
		LogId: logID, ResumePoint: &pb.TimeSpec{},
	}}}
}

func missingLogID(relativePath string) string {
	id := uuid.NewV4()
	return base64.StdEncoding.EncodeToString(append(id[:], relativePath...))
}

// templatedLocalConfig files sessions by submitting user, so a hostile user
// name reaches the path expander.
func templatedLocalConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	return &config.Config{
		Server: config.ServerConfig{Mode: "local"},
		LocalStorage: config.LocalStorageConfig{
			LogDirectory: dir,
			IologDir:     filepath.Join(dir, "%{user}"),
			IologFile:    "%{seq}",
			IologMode:    0o600,
		},
	}
}

// fileAsDirectory returns a path that cannot be used as a directory, standing
// in for any environmental failure (permissions, a full or broken disk).
func fileAsDirectory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

func brokenLocalConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		Server:       config.ServerConfig{Mode: "local"},
		LocalStorage: config.LocalStorageConfig{LogDirectory: fileAsDirectory(t), IologMode: 0o600},
	}
}

func relayConfig(cacheDir string, requireUpstream bool) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Mode: "relay"},
		Relay: config.RelayConfig{
			// Port 1 on loopback refuses the connection.
			UpstreamHost:        "127.0.0.1:1",
			RequireUpstream:     requireUpstream,
			ConnectTimeout:      time.Second,
			RelayCacheDirectory: cacheDir,
		},
	}
}

// TestFailedSessionCreationEndsOnlyThatConnection drives the real session
// factories into every kind of constructor failure. Each must answer with an
// ErrorMessage and close, without panicking and without counting a session.
func TestFailedSessionCreationEndsOnlyThatConnection(t *testing.T) {
	noSubmitTime := acceptFrom("alice", false)
	noSubmitTime.GetAcceptMsg().SubmitTime = nil

	tests := []struct {
		name string
		cfg  *config.Config
		msg  *pb.ClientMessage
	}{
		{"local I/O, user is a parent reference", templatedLocalConfig(t), acceptFrom("..", true)},
		{"local event-only, user is a parent reference", templatedLocalConfig(t), acceptFrom("..", false)},
		{"local event-only without submit_time", templatedLocalConfig(t), noSubmitTime},
		{"local I/O, unusable log directory", brokenLocalConfig(t), acceptFrom("alice", true)},
		{"local event-only, unusable log directory", brokenLocalConfig(t), acceptFrom("alice", false)},
		{"local restart, log_id is not base64", templatedLocalConfig(t), restartOf("!!!")},
		{"local restart, log_id is too short", templatedLocalConfig(t), restartOf("YWJj")},
		{"local restart, unknown session", templatedLocalConfig(t), restartOf(missingLogID("no/such/session"))},
		{"local restart, log_id leaves the log directory", templatedLocalConfig(t), restartOf(missingLogID("../../etc"))},
		{"relay I/O, unusable cache directory", relayConfig(fileAsDirectory(t), false), acceptFrom("alice", true)},
		{"relay event-only, unusable cache directory", relayConfig(fileAsDirectory(t), false), acceptFrom("alice", false)},
		{"relay restart, log_id is not base64", relayConfig(t.TempDir(), false), restartOf("!!!")},
		{"relay restart, unknown session", relayConfig(t.TempDir(), false), restartOf(missingLogID(""))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := countSessions()
			lh := startHandler(t, tc.cfg, nil)

			lh.send(t, tc.msg)
			if got := lh.reply(t).GetError(); got != "Internal Server Error" {
				t.Errorf("error reply = %q, want %q", got, "Internal Server Error")
			}
			lh.expectClosed(t)
			lh.expectReturned(t)

			if lh.handler.session != nil {
				t.Errorf("handler kept a session: %#v", lh.handler.session)
			}
			if after := countSessions(); after != before {
				t.Errorf("session counters moved from %+v to %+v", before, after)
			}
			if n := lh.registry.Len(); n != 0 {
				t.Errorf("registry holds %d sessions, want 0", n)
			}
		})
	}
}

// TestRequireUpstreamRefusalLeavesNoSession covers the refusal that answers
// with an ErrorMessage but leaves the connection open: whatever the client does
// next must find no session.
func TestRequireUpstreamRefusalLeavesNoSession(t *testing.T) {
	ioBuffer := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{}, Data: []byte("x"),
	}}}
	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}

	accepts := []struct {
		name         string
		expectIobufs bool
	}{{"I/O accept", true}, {"event-only accept", false}}
	followUps := []struct {
		name string
		msg  *pb.ClientMessage // nil: just disconnect
	}{
		{"disconnect", nil},
		{"I/O buffer", ioBuffer},
		{"exit", exit},
		{"second accept", acceptFrom("alice", true)},
	}
	for _, accept := range accepts {
		for _, followUp := range followUps {
			t.Run(accept.name+" then "+followUp.name, func(t *testing.T) {
				before := countSessions()
				lh := startHandler(t, relayConfig(t.TempDir(), true), nil)

				lh.send(t, acceptFrom("alice", accept.expectIobufs))
				if got := lh.reply(t).GetError(); !strings.Contains(got, "require_upstream") {
					t.Fatalf("error reply = %q, want the require_upstream refusal", got)
				}
				switch followUp.name {
				case "I/O buffer":
					lh.send(t, followUp.msg)
					if got := lh.reply(t).GetError(); got != stateMachineErrorText {
						t.Errorf("reply to a buffer after a refusal = %q, want %q", got, stateMachineErrorText)
					}
				case "second accept":
					lh.send(t, followUp.msg)
					if got := lh.reply(t).GetError(); !strings.Contains(got, "require_upstream") {
						t.Errorf("reply to a second accept = %q, want another refusal", got)
					}
				case "exit":
					lh.send(t, followUp.msg)
				}
				if err := lh.conn.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				lh.expectReturned(t)

				if lh.handler.session != nil {
					t.Errorf("handler kept a session: %#v", lh.handler.session)
				}
				if after := countSessions(); after != before {
					t.Errorf("session counters moved from %+v to %+v", before, after)
				}
			})
		}
	}
}

// TestSessionFactoriesReturnNilInterfaceOnFailure pins the factories
// themselves: a nil *Session boxed in a SessionHandler compares unequal to nil.
func TestSessionFactoriesReturnNilInterfaceOnFailure(t *testing.T) {
	h := NewHandler(&mockConnForRuncwd{}, &config.Config{})
	f := &h.sessionFactories
	local := &brokenLocalConfig(t).LocalStorage
	relayCfg := &relayConfig(fileAsDirectory(t), false).Relay
	accept := acceptFrom("alice", true).GetAcceptMsg()
	restart := restartOf("!!!").GetRestartMsg()

	factories := []struct {
		name   string
		create func() (SessionHandler, error)
	}{
		{"local I/O", func() (SessionHandler, error) { return f.newLocalStorageSession(uuid.NewV4(), accept, local) }},
		{"local event", func() (SessionHandler, error) { return f.newLocalEventSession(uuid.NewV4(), accept, local) }},
		{"relay", func() (SessionHandler, error) { return f.newRelaySession(uuid.NewV4(), accept, relayCfg) }},
		{"local restart", func() (SessionHandler, error) { return f.newLocalRestartSession(restart, local) }},
		{"relay restart", func() (SessionHandler, error) { return f.newRelayRestartSession(restart, relayCfg) }},
	}
	for _, tc := range factories {
		t.Run(tc.name, func(t *testing.T) {
			session, err := tc.create()
			if err == nil {
				t.Fatal("factory succeeded; the case no longer exercises a failure")
			}
			if session != nil {
				t.Errorf("session = %#v, want a nil interface", session)
			}
		})
	}
}

// TestFailedFactoryResultIsNeverStored pins the call sites independently of the
// factories: even one that hands back a typed nil with its error must not get
// it into the handler.
func TestFailedFactoryResultIsNeverStored(t *testing.T) {
	boom := errors.New("boom")
	typedNil := func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
		return (*storage.Session)(nil), boom
	}
	typedNilRelay := func(uuid.UUID, *pb.AcceptMessage, *config.RelayConfig) (SessionHandler, error) {
		return (*relay.Session)(nil), boom
	}

	tests := []struct {
		name string
		mode string
		msg  *pb.ClientMessage
	}{
		{"local I/O", "local", acceptFrom("alice", true)},
		{"local event-only", "local", acceptFrom("alice", false)},
		{"relay I/O", "relay", acceptFrom("alice", true)},
		{"relay event-only", "relay", acceptFrom("alice", false)},
		{"local restart", "local", restartOf("x")},
		{"relay restart", "relay", restartOf("x")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(&mockConnForRuncwd{}, &config.Config{Server: config.ServerConfig{Mode: tc.mode}})
			h.sessionFactories.newLocalStorageSession = typedNil
			h.sessionFactories.newLocalEventSession = typedNil
			h.sessionFactories.newRelaySession = typedNilRelay
			h.sessionFactories.newLocalRestartSession = func(*pb.RestartMessage, *config.LocalStorageConfig) (SessionHandler, error) {
				return (*storage.Session)(nil), boom
			}
			h.sessionFactories.newRelayRestartSession = func(*pb.RestartMessage, *config.RelayConfig) (SessionHandler, error) {
				return (*relay.Session)(nil), boom
			}

			if _, err := h.processMessage(tc.msg); !errors.Is(err, boom) {
				t.Fatalf("processMessage error = %v, want %v", err, boom)
			}
			if h.session != nil {
				t.Errorf("handler stored the failed session: %#v", h.session)
			}
		})
	}
}

// TestPanickingSessionStillRunsHandlerCleanup: the server recovers a panic per
// connection, which is only safe if unwinding Handle still closes the session,
// drops its registry entry and the connection, and returns its count.
func TestPanickingSessionStillRunsHandlerCleanup(t *testing.T) {
	before := countSessions()
	closed := make(chan struct{})
	lh := startHandler(t, templatedLocalConfig(t), func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return &mockSessionHandler{
				t:              t,
				HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) { panic("session blew up") },
				CloseFn:        func() error { close(closed); return nil },
			}, nil
		}
	})

	lh.send(t, acceptFrom("alice", true))
	lh.expectClosed(t)
	if r := <-lh.done; r != "session blew up" {
		t.Fatalf("Handle panicked with %v, want the session's panic to reach the caller", r)
	}
	select {
	case <-closed:
	default:
		t.Error("session was not closed while the panic unwound")
	}
	if n := lh.registry.Len(); n != 0 {
		t.Errorf("registry holds %d sessions, want 0", n)
	}
	if got := countSessions().active; got != before.active {
		t.Errorf("active sessions = %d, want %d", got, before.active)
	}
}
