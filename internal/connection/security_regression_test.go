// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/security_regression_test.go
package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// secTimeout only bounds a test that is about to fail: nothing on a passing run
// waits for it.
const secTimeout = 5 * time.Second

// secHarness is a handler on one end of a pipe whose session factories are
// mocks that count how often a session was built.
type secHarness struct {
	h       *Handler
	client  net.Conn
	logDir  string
	created atomic.Int32
	// got receives every message that reaches a mock session.
	got chan *pb.ClientMessage
}

func newSecHarness(t *testing.T, mode string) *secHarness {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	s := &secHarness{client: clientConn, logDir: t.TempDir(), got: make(chan *pb.ClientMessage, 16)}
	s.h = NewHandler(serverConn, &config.Config{
		Server:       config.ServerConfig{Mode: mode, ServerID: "t", ServerTimeout: secTimeout},
		LocalStorage: config.LocalStorageConfig{LogDirectory: s.logDir},
	})

	build := func() (SessionHandler, error) {
		s.created.Add(1)
		return s.session(t), nil
	}
	f := &s.h.sessionFactories
	f.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
		return build()
	}
	f.newLocalEventSession = f.newLocalStorageSession
	f.newRelaySession = func(uuid.UUID, *pb.AcceptMessage, *config.RelayConfig) (SessionHandler, error) {
		return build()
	}
	f.newLocalRestartSession = func(*pb.RestartMessage, *config.LocalStorageConfig) (SessionHandler, error) {
		return build()
	}
	f.newRelayRestartSession = func(*pb.RestartMessage, *config.RelayConfig) (SessionHandler, error) {
		return build()
	}
	return s
}

func (s *secHarness) session(t *testing.T) *mockSessionHandler {
	return &mockSessionHandler{t: t, HandleClientFn: func(m *pb.ClientMessage) (*pb.ServerMessage, error) {
		s.got <- m
		return nil, nil
	}}
}

// serve runs Handle and returns the client's processor and a channel that is
// closed when the handler is finished with the connection.
func (s *secHarness) serve(t *testing.T) (protocol.Processor, <-chan struct{}) {
	t.Helper()
	if err := s.client.SetDeadline(time.Now().Add(secTimeout)); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.h.Handle()
	}()
	t.Cleanup(func() {
		_ = s.client.Close()
		<-done
	})
	return protocol.NewProcessor(s.client, s.client), done
}

func requireDone(t *testing.T, done <-chan struct{}, why string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(secTimeout):
		t.Fatal(why)
	}
}

func secStr(key, val string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: val}}
}

// secInfo is a complete, valid info list with override applied on top: the entry
// with the same key is replaced, or override is appended.
func secInfo(override *pb.InfoMessage) []*pb.InfoMessage {
	infos := []*pb.InfoMessage{
		secStr("submituser", "alice"),
		secStr("submithost", "web01"),
		secStr("runuser", "root"),
		secStr("command", "/bin/ls"), {Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"/bin/ls"}}}},
	}
	if override == nil {
		return infos
	}
	for i, info := range infos {
		if info.Key == override.Key {
			infos[i] = override
			return infos
		}
	}
	return append(infos, override)
}

func secAccept(expectIO bool, infos []*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime:   &pb.TimeSpec{TvSec: 1},
		ExpectIobufs: expectIO,
		InfoMsgs:     infos,
	}}}
}

func secExit() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}
}

// secIoBuffers wraps one IoBuffer in each of the five stream message types.
var secIoBuffers = []struct {
	name string
	wrap func(*pb.IoBuffer) *pb.ClientMessage
}{
	{"ttyin", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: b}}
	}},
	{"ttyout", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: b}}
	}},
	{"stdin", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: b}}
	}},
	{"stdout", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: b}}
	}},
	{"stderr", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: b}}
	}},
}

func secValidBuffer() *pb.IoBuffer {
	return &pb.IoBuffer{Delay: &pb.TimeSpec{TvSec: 1, TvNsec: 1}, Data: []byte("x")}
}

// Pins the pre-session state guard for every stream type, window-size and
// suspend. Without it an unauthenticated peer keeps a connection slot open and
// draws error replies, or reaches a handler with no session.
func TestStreamAndControlMessagesBeforeAcceptAreFatal(t *testing.T) {
	msgs := map[string]*pb.ClientMessage{
		"winsize": {Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{
			Delay: &pb.TimeSpec{TvSec: 1}, Rows: 24, Cols: 80,
		}}},
		"suspend": {Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{
			Delay: &pb.TimeSpec{TvSec: 1}, Signal: "TSTP",
		}}},
	}
	for _, stream := range secIoBuffers {
		msgs[stream.name] = stream.wrap(secValidBuffer())
	}

	for name, msg := range msgs {
		t.Run(name, func(t *testing.T) {
			s := newSecHarness(t, "local")
			cp, done := s.serve(t)

			if err := cp.WriteClientMessage(msg); err != nil {
				t.Fatalf("write: %v", err)
			}
			resp, err := cp.ReadServerMessage()
			if err != nil {
				t.Fatalf("read error reply: %v", err)
			}
			if got := resp.GetError(); got != "state machine error" {
				t.Fatalf("reply = %T %q, want the error \"state machine error\"", resp.Type, got)
			}
			requireDone(t, done, "handler kept reading after a state machine error")
			if n := s.created.Load(); n != 0 {
				t.Fatalf("%d sessions were created", n)
			}
		})
	}
}

// Pins that an ExitMessage with no preceding Accept cannot create a session or
// keep the connection open. Without it a peer could fabricate session state from
// a lone exit record.
func TestExitBeforeAcceptEndsConnectionWithoutSession(t *testing.T) {
	s := newSecHarness(t, "local")
	cp, done := s.serve(t)

	if err := cp.WriteClientMessage(secExit()); err != nil {
		t.Fatalf("write ExitMessage: %v", err)
	}
	// The current server hangs up without a reply; a commit_point or log_id
	// would mean it believed there was a session.
	if resp, err := cp.ReadServerMessage(); err == nil && resp.GetError() == "" {
		t.Fatalf("ExitMessage before Accept was answered with %T", resp.Type)
	}
	requireDone(t, done, "handler kept reading after an ExitMessage with no session")
	if n := s.created.Load(); n != 0 {
		t.Fatalf("%d sessions were created", n)
	}
}

// Pins the delay and data checks on all five stream types, not only ttyout.
// Without them one record with a bad delay makes everything after it
// unreplayable, hiding the rest of the session from the auditor.
func TestInvalidIoBufferRefusedForEveryStreamType(t *testing.T) {
	bad := map[string]func(*pb.IoBuffer){
		"empty data":       func(b *pb.IoBuffer) { b.Data = []byte{} },
		"negative tv_sec":  func(b *pb.IoBuffer) { b.Delay.TvSec = -1 },
		"negative tv_nsec": func(b *pb.IoBuffer) { b.Delay.TvNsec = -1 },
		"tv_nsec of 1e9":   func(b *pb.IoBuffer) { b.Delay.TvNsec = 1_000_000_000 },
		"missing delay":    func(b *pb.IoBuffer) { b.Delay = nil },
	}

	for _, stream := range secIoBuffers {
		for name, spoil := range bad {
			t.Run(stream.name+"/"+name, func(t *testing.T) {
				s := newSecHarness(t, "local")
				s.h.session = s.session(t)
				buf := secValidBuffer()
				spoil(buf)

				_, err := s.h.processMessage(stream.wrap(buf))
				if err == nil || err.Error() != "invalid IoBuffer" {
					t.Fatalf("error = %v, want invalid IoBuffer", err)
				}
				if len(s.got) != 0 {
					t.Fatal("the invalid buffer reached the session store")
				}
			})
		}

		t.Run(stream.name+"/valid", func(t *testing.T) {
			s := newSecHarness(t, "local")
			s.h.session = s.session(t)
			buf := secValidBuffer()
			buf.Delay.TvNsec = 999_999_999

			if _, err := s.h.processMessage(stream.wrap(buf)); err != nil {
				t.Fatalf("valid buffer refused: %v", err)
			}
			if len(s.got) != 1 {
				t.Fatal("the valid buffer did not reach the session store")
			}
		})
	}
}

// Pins every evlog_new bound on Accept, Reject and Alert, before and during a
// session. Without one, an oversized or out-of-range value reaches the path
// expander, the event line and log.json, or gets a relayed journal rejected.
func TestEveryInfoBoundAppliesToAcceptRejectAndAlert(t *testing.T) {
	// Spelled out rather than ranged over evlogStringLimits, so that deleting an
	// entry from that map fails here instead of silently shrinking the test.
	stringBounds := []struct {
		key   string
		limit int
	}{
		{"command", 4095},
		{"runchroot", 4095},
		{"runcwd", 4095},
		{"source", 4095},
		{"submitcwd", 4095},
		{"ttyname", 4095},
		{"submithost", 1023},
		{"runuser", 255},
		{"rungroup", 255},
		{"submituser", 255},
		{"submitgroup", 255},
	}

	type bound struct {
		name     string
		ok, over *pb.InfoMessage
		want     string
	}
	var bounds []bound
	for _, b := range stringBounds {
		bounds = append(bounds, bound{
			name: b.key,
			ok:   secStr(b.key, strings.Repeat("a", b.limit)),
			over: secStr(b.key, strings.Repeat("a", b.limit+1)),
			want: fmt.Sprintf("%s is %d bytes, limit is %d", b.key, b.limit+1, b.limit),
		})
	}
	num := func(key string, v int64) *pb.InfoMessage {
		return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numval{Numval: v}}
	}
	for _, key := range []string{"runuid", "rungid"} {
		for _, v := range []int64{-1, 4294967295} {
			bounds = append(bounds, bound{
				name: fmt.Sprintf("%s=%d", key, v),
				ok:   num(key, 4294967294),
				over: num(key, v),
				want: fmt.Sprintf("%s is %d, must be", key, v),
			})
		}
	}

	messages := []struct {
		name  string
		build func([]*pb.InfoMessage) *pb.ClientMessage
	}{
		{"AcceptMessage", func(i []*pb.InfoMessage) *pb.ClientMessage { return secAccept(true, i) }},
		{"RejectMessage", func(i []*pb.InfoMessage) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
				SubmitTime: &pb.TimeSpec{TvSec: 2}, Reason: "denied", InfoMsgs: i,
			}}}
		}},
		{"AlertMessage", func(i []*pb.InfoMessage) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
				AlertTime: &pb.TimeSpec{TvSec: 2}, Reason: "alert", InfoMsgs: i,
			}}}
		}},
	}

	for _, m := range messages {
		for _, midSession := range []bool{false, true} {
			for _, b := range bounds {
				phase := "pre-session"
				if midSession {
					phase = "mid-session"
				}
				t.Run(m.name+"/"+phase+"/"+b.name, func(t *testing.T) {
					newHandler := func() *secHarness {
						s := newSecHarness(t, "local")
						if midSession {
							s.h.session = s.session(t)
						}
						return s
					}

					if _, err := newHandler().h.processMessage(m.build(secInfo(b.ok))); err != nil {
						t.Fatalf("value at the bound was refused: %v", err)
					}

					s := newHandler()
					_, err := s.h.processMessage(m.build(secInfo(b.over)))
					if err == nil || !strings.Contains(err.Error(), m.name+": "+b.want) {
						t.Fatalf("error = %v, want %q", err, m.name+": "+b.want)
					}
					if s.created.Load() != 0 || len(s.got) != 0 {
						t.Fatal("the refused message reached a session")
					}
					if entries, err := os.ReadDir(s.logDir); err != nil || len(entries) != 0 {
						t.Fatalf("the refused message was written to disk: %v (%v)", entries, err)
					}
				})
			}
		}
	}
}

// Pins the required AcceptMessage keys. Without them a command is recorded with
// no submitting user, host, target user or command line.
func TestAcceptWithoutRequiredKeyCreatesNoSession(t *testing.T) {
	for _, key := range []string{"submituser", "submithost", "runuser", "command"} {
		missing := func() []*pb.InfoMessage {
			var infos []*pb.InfoMessage
			for _, info := range secInfo(nil) {
				if info.Key != key {
					infos = append(infos, info)
				}
			}
			return infos
		}
		variants := map[string][]*pb.InfoMessage{
			"missing": missing(),
			"empty":   secInfo(secStr(key, "")),
		}
		for variant, infos := range variants {
			for _, expectIO := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/expect_iobufs=%t", key, variant, expectIO), func(t *testing.T) {
					direct := newSecHarness(t, "local")
					_, err := direct.h.processMessage(secAccept(expectIO, infos))
					want := "AcceptMessage missing required field: " + key
					if err == nil || err.Error() != want {
						t.Fatalf("error = %v, want %q", err, want)
					}

					s := newSecHarness(t, "local")
					cp, done := s.serve(t)
					if err := cp.WriteClientMessage(secAccept(expectIO, infos)); err != nil {
						t.Fatalf("write: %v", err)
					}
					resp, err := cp.ReadServerMessage()
					if err != nil {
						t.Fatalf("read error reply: %v", err)
					}
					if resp.GetError() == "" {
						t.Fatalf("client was not sent an error, got %T", resp.Type)
					}
					requireDone(t, done, "handler kept the connection after refusing the Accept")
					if direct.created.Load() != 0 || s.created.Load() != 0 {
						t.Fatal("a session was created for a refused Accept")
					}
				})
			}
		}
	}
}

// freezeLimiter empties the token bucket and dates the last refill in the
// future, so that no token is granted until thawLimiter.
func freezeLimiter(h *Handler) {
	h.rateLimitMutex.Lock()
	defer h.rateLimitMutex.Unlock()
	h.rateTokens = 0
	h.rateLastRefill = time.Now().Add(time.Hour)
}

func thawLimiter(h *Handler) {
	h.rateLimitMutex.Lock()
	defer h.rateLimitMutex.Unlock()
	h.rateLastRefill = time.Now().Add(-time.Second)
}

// Pins that the rate limit is back-pressure: Handle holds a message until a
// token is available and then delivers it, in order. Dropping or bypassing it
// would let a flood lose audit records or remove the bound altogether.
func TestRateLimiterHoldsMessagesAndDropsNone(t *testing.T) {
	s := newSecHarness(t, "local")
	s.h.session = s.session(t)
	freezeLimiter(s.h)
	cp, done := s.serve(t)

	written := make(chan error, 1)
	go func() {
		var err error
		for _, data := range []string{"one", "two", "three"} {
			buf := secValidBuffer()
			buf.Data = []byte(data)
			if err = cp.WriteClientMessage(secIoBuffers[1].wrap(buf)); err != nil {
				break
			}
		}
		written <- err
	}()

	select {
	case m := <-s.got:
		t.Fatalf("%T was processed with no token available", m.Type)
	case <-done:
		t.Fatal("handler closed the connection instead of waiting for a token")
	case <-time.After(100 * time.Millisecond):
	}

	thawLimiter(s.h)
	for _, want := range []string{"one", "two", "three"} {
		select {
		case m := <-s.got:
			if got := string(m.GetTtyoutBuf().GetData()); got != want {
				t.Fatalf("delivered %q, want %q", got, want)
			}
		case <-time.After(secTimeout):
			t.Fatalf("message %q was never delivered", want)
		}
	}
	if err := <-written; err != nil {
		t.Fatalf("write: %v", err)
	}
}

// Pins that a handler waiting for a rate token returns when the server context
// is cancelled. Without it a throttled client pins shutdown.
func TestRateLimitedHandlerReturnsOnCancel(t *testing.T) {
	s := newSecHarness(t, "local")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.h.ctx = ctx
	s.h.session = s.session(t)
	freezeLimiter(s.h)
	cp, done := s.serve(t)
	// Runs before serve's cleanup, which waits for Handle: if cancellation is
	// ignored, this lets the handler out so the test fails instead of hanging.
	t.Cleanup(func() { thawLimiter(s.h) })

	// The write returns once the handler has read the whole frame.
	if err := cp.WriteClientMessage(secIoBuffers[1].wrap(secValidBuffer())); err != nil {
		t.Fatalf("write: %v", err)
	}
	cancel()
	requireDone(t, done, "handler ignored cancellation while rate-limited")
	if len(s.got) != 0 {
		t.Fatal("a message was processed without a token")
	}
}

// Pins the error waitForRateToken returns when it is cancelled mid-wait.
func TestWaitForRateTokenCancelledMidWait(t *testing.T) {
	s := newSecHarness(t, "local")
	freezeLimiter(s.h)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	result := make(chan error, 1)
	go func() { result <- s.h.waitForRateToken(ctx) }()
	select {
	case err := <-result:
		t.Fatalf("returned %v with no token available", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	case <-time.After(secTimeout):
		thawLimiter(s.h)
		t.Fatal("did not return after cancellation")
	}
}

// Pins that a handler built without a session registry (management API off)
// serves accept, exit, restart and disconnect. A panic here would let any client
// take the daemon down.
func TestNilRegistryHandlerDoesNotPanic(t *testing.T) {
	restart := &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
		LogId: "abc", ResumePoint: &pb.TimeSpec{TvSec: 1},
	}}}
	openers := map[string]*pb.ClientMessage{
		"accept":            secAccept(true, secInfo(nil)),
		"event-only accept": secAccept(false, secInfo(nil)),
		"restart":           restart,
	}

	for _, mode := range []string{"local", "relay"} {
		for name, opener := range openers {
			for _, sendExit := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/exit=%t", mode, name, sendExit), func(t *testing.T) {
					s := newSecHarness(t, mode)
					if s.h.registry != nil {
						t.Fatal("precondition: the handler has a registry")
					}
					cp, done := s.serve(t)
					// The only replies are log_id messages the mocks do not send
					// for an Accept, so drain whatever does arrive.
					drained := make(chan struct{})
					go func() {
						defer close(drained)
						_, _ = io.Copy(io.Discard, s.client)
					}()

					if err := cp.WriteClientMessage(opener); err != nil {
						t.Fatalf("write opener: %v", err)
					}
					if sendExit {
						if err := cp.WriteClientMessage(secExit()); err != nil {
							t.Fatalf("write exit: %v", err)
						}
					} else {
						_ = s.client.Close()
					}
					requireDone(t, done, "handler did not finish")
					_ = s.client.Close()
					<-drained
					if s.created.Load() != 1 {
						t.Fatalf("sessions created = %d, want 1", s.created.Load())
					}
				})
			}
		}
	}
}
