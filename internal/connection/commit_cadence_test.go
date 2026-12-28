// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/commit_cadence_test.go

package connection

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// tickStep is one thing that happens to a commitClock: a record of micros
// microseconds is stored, or the timer ticks.
type tickStep struct {
	tick   bool
	micros int32
	// sends is the position a tick is to send, -1 for none.
	sends int32
}

func stored(micros int32) tickStep    { return tickStep{micros: micros} }
func tickSends(micros int32) tickStep { return tickStep{tick: true, sends: micros} }

var quietTick = tickSends(-1)

// Each tick sends the position taken at the one before, and never one that
// covers a record stored since.
func TestCommitTimerSendsWhatWasStoredATickEarlier(t *testing.T) {
	cases := map[string]struct {
		resumeAt int32
		steps    []tickStep
		running  bool // whether the timer is left running
	}{
		"one record": {steps: []tickStep{stored(3), quietTick, tickSends(3)}},
		"records between the ticks": {
			steps: []tickStep{stored(1), quietTick, stored(2), tickSends(1), stored(4), tickSends(3), tickSends(7)},
		},
		"a record that takes no time, after the position was taken": {
			steps: []tickStep{stored(1), stored(2), quietTick, stored(0), tickSends(1), tickSends(3)},
		},
		"a record that takes no time, with only one before the position": {
			steps: []tickStep{stored(3), quietTick, stored(0), tickSends(0), tickSends(3)},
		},
		"records that all take no time": {
			steps: []tickStep{stored(0), quietTick, tickSends(0)},
		},
		"no time, and another record after the position was taken": {
			steps: []tickStep{stored(0), quietTick, stored(0), quietTick, tickSends(0)},
		},
		"no time, after the session was acknowledged": {
			steps: []tickStep{stored(1), quietTick, tickSends(1), stored(0), quietTick},
		},
		"a resumed session": {resumeAt: 3, steps: []tickStep{stored(2), quietTick, tickSends(5)}},
		"a resumed session and a record that takes no time": {
			resumeAt: 3,
			steps:    []tickStep{stored(0), quietTick, stored(0), quietTick, tickSends(3)},
		},
		"the next tick is still to come": {steps: []tickStep{stored(1), quietTick}, running: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var clock commitClock
			if tc.resumeAt > 0 {
				clock.resume(&pb.TimeSpec{TvNsec: tc.resumeAt * 1000})
			}
			for i, step := range tc.steps {
				if !step.tick {
					if !clock.record(bufferOf("ttyout", step.micros)) {
						t.Fatalf("step %d: not taken for a record", i)
					}
					clock.schedule(time.Hour)
					continue
				}
				if clock.tick.IsZero() {
					t.Fatalf("step %d: the timer is not running", i)
				}
				point, send := clock.advance(time.Hour)
				got := int32(-1)
				if send {
					got = int32(point / time.Microsecond)
					clock.acknowledged(timeSpec(point))
				}
				if got != step.sends {
					t.Fatalf("step %d: tick sends %d, want %d", i, got, step.sends)
				}
			}
			if running := !clock.tick.IsZero(); running != tc.running {
				t.Errorf("timer running = %v, want %v", running, tc.running)
			}
		})
	}
}

// cadenceInterval stands in for ACK_FREQUENCY.
const cadenceInterval = 40 * time.Millisecond

// cadenceStep is one thing a client does: it sends msg, waits for a
// commit_point covering await, or lets time pass.
type cadenceStep struct {
	msg   *pb.ClientMessage
	await int32
	pause time.Duration
}

func sendStep(msg *pb.ClientMessage) cadenceStep { return cadenceStep{msg: msg} }
func awaitStep(micros int32) cadenceStep         { return cadenceStep{await: micros} }
func pauseStep(intervals float64) cadenceStep {
	return cadenceStep{pause: time.Duration(intervals * float64(cadenceInterval))}
}

// watchedRecord is a record of the I/O log as the server read it.
type watchedRecord struct {
	at   time.Duration // the session time it ends at
	read time.Time
}

// commitWatcher stands between the handler and its protocol processor and checks
// every commit_point written against what had been read by then.
type commitWatcher struct {
	protocol.Processor
	t        *testing.T
	ctx      context.Context
	onCommit func()

	mu      sync.Mutex
	records []watchedRecord
	clock   commitClock // only its sum of the delays
	exit    bool        // an ExitMessage has been read
}

func (w *commitWatcher) ReadClientMessage() (*pb.ClientMessage, error) {
	msg, err := w.Processor.ReadClientMessage()
	if err == nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.clock.record(msg) {
			w.records = append(w.records, watchedRecord{at: w.clock.stored, read: time.Now()})
		}
		w.exit = w.exit || msg.GetExitMsg() != nil
	}
	return msg, err
}

func (w *commitWatcher) WriteServerMessageContext(ctx context.Context, msg *pb.ServerMessage) error {
	if point := msg.GetCommitPoint(); point != nil {
		w.check(protocol.DelayDuration(point))
		if w.onCommit != nil {
			defer w.onCommit()
		}
	}
	return w.Processor.WriteServerMessageContext(ctx, msg)
}

func (w *commitWatcher) check(point time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	switch {
	case w.exit: // the answer to the exit covers everything
	case w.ctx.Err() != nil && len(w.records) > 0 && point < w.clock.stored:
		// Strictly before the last record, which is the shutdown's rule.
	default:
		for _, r := range w.records {
			if age := now.Sub(r.read); r.at <= point && age < cadenceInterval {
				w.t.Errorf("commit_point %v covers a record at %v, read %v ago; want at least %v",
					point, r.at, age, cadenceInterval)
			}
		}
	}
}

// cadenceModes are the ways an I/O session is stored.
func cadenceModes() map[string]func(*testing.T) *config.Config {
	modes := commitModes()
	delete(modes, "local, compress")
	return modes
}

// A commit_point sent while a session runs covers only records stored at least a
// full interval before, so an exit sent behind a record is read first. A record
// left alone is acknowledged all the same.
func TestCommitPointsLagBehindTheRecords(t *testing.T) {
	out := func(micros int32) cadenceStep { return sendStep(bufferOf("ttyout", micros)) }
	var stream []cadenceStep
	for range 12 {
		stream = append(stream, out(1), pauseStep(0.25))
	}
	scripts := map[string][]cadenceStep{
		"one record":      {out(3)},
		"two records":     {out(1), out(2)},
		"zero-delay tail": {out(3), out(0)},
		"an idle session": {out(3), awaitStep(3), pauseStep(2)},
		"a record after a pause longer than the interval": {out(1), awaitStep(1), out(2)},
		"a zero-delay record after the position was taken": {
			out(1), out(2), pauseStep(1.5), out(0), pauseStep(1),
		},
		"a steady stream": stream,
		"window size and suspend": {
			sendStep(winsizeOf(&pb.TimeSpec{TvNsec: 1000}, 24, 80)), awaitStep(1),
			sendStep(suspendOf(&pb.TimeSpec{TvNsec: 2000}, "TSTP")),
		},
		"records that all take no time": {out(0), out(0), pauseStep(4)},
	}
	moments := []string{"exit", "shutdown before the exit", "shutdown behind the exit", "shutdown at the first commit point"}
	for mode, newConfig := range cadenceModes() {
		for name, steps := range scripts {
			for _, moment := range moments {
				t.Run(mode+"/"+name+"/"+moment, func(t *testing.T) {
					t.Parallel()
					runCadence(t, newConfig(t), steps, moment)
				})
			}
		}
	}
}

// runCadence plays steps against a handler and ends the session at moment.
func runCadence(t *testing.T, cfg *config.Config, steps []cadenceStep, moment string) {
	t.Helper()
	ctx, shutDown := context.WithCancel(t.Context())
	t.Cleanup(shutDown)
	lh := startHandler(t, cfg, func(h *Handler) {
		h.ctx = ctx
		h.commitInterval = cadenceInterval
		watcher := &commitWatcher{Processor: h.processor, t: t, ctx: ctx}
		if moment == "shutdown at the first commit point" {
			watcher.onCommit = sync.OnceFunc(shutDown)
		}
		h.processor = watcher
	})
	// Read all along: a commit_point can arrive at any time.
	replies := make(chan *pb.ServerMessage, 64)
	go func() {
		defer close(replies)
		for {
			reply, err := lh.client.ReadServerMessage()
			if err != nil {
				return
			}
			replies <- reply
		}
	}()
	// The writes fail once a shutdown has closed the connection.
	send := func(msg *pb.ClientMessage) {
		if err := lh.client.WriteClientMessage(msg); err != nil && ctx.Err() == nil {
			t.Errorf("WriteClientMessage(%T): %v", msg.Type, err)
		}
	}
	await := func(micros int32) {
		for reply := range replies {
			point := reply.GetCommitPoint()
			if point != nil && protocol.DelayDuration(point) >= time.Duration(micros)*time.Microsecond {
				return
			}
		}
		if ctx.Err() == nil {
			t.Errorf("closed before a commit_point covered %dus", micros)
		}
	}

	send(acceptFrom("alice", true))
	for _, step := range steps {
		switch {
		case step.msg != nil:
			send(step.msg)
		case step.await > 0:
			await(step.await)
		default:
			// Not synchronisation: the passing of time is what is tested, and
			// the check holds however long it takes.
			time.Sleep(step.pause)
		}
	}
	switch moment {
	case "shutdown before the exit":
		shutDown()
	case "shutdown behind the exit":
		send(exitOf(0, ""))
		shutDown()
	default:
		send(exitOf(0, ""))
	}
	for reply := range replies {
		if reply.GetError() != "" && ctx.Err() == nil {
			t.Errorf("reply = %v", reply)
		}
	}
	lh.expectReturned(t)
}

// With the real interval, a short command gets one commit_point, the one that
// answers its exit.
func TestShortCommandIsAcknowledgedOnlyByItsExit(t *testing.T) {
	for mode, newConfig := range commitModes() {
		t.Run(mode, func(t *testing.T) {
			lh := startHandler(t, newConfig(t), nil)
			lh.send(t, acceptFrom("alice", true))
			lh.reply(t)
			for _, micros := range []int32{1, 2, 0} {
				lh.send(t, bufferOf("ttyout", micros))
			}
			lh.send(t, exitOf(0, ""))
			requireCommit(t, lh, 3)
			lh.expectClosed(t)
			lh.expectReturned(t)
		})
	}
}

// The timer's wake-ups do not stand in for a message from the client.
func TestCommitTimerKeepsTheIdleTimeout(t *testing.T) {
	cases := map[string]struct {
		idle, interval time.Duration
		acknowledged   bool
	}{
		"idle_timeout after several ticks":  {idle: 500 * time.Millisecond, interval: 20 * time.Millisecond, acknowledged: true},
		"idle_timeout before the next tick": {idle: 100 * time.Millisecond, interval: time.Hour},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := localCommitConfig(t, false, false)
			cfg.Server.IdleTimeout = tc.idle
			lh := startHandler(t, cfg, func(h *Handler) { h.commitInterval = tc.interval })
			lh.send(t, acceptFrom("alice", true))
			lh.reply(t)
			started := time.Now()
			lh.send(t, bufferOf("ttyout", 1))
			if tc.acknowledged {
				requireCommit(t, lh, 1)
			}
			lh.expectClosed(t)
			lh.expectReturned(t)
			if took := time.Since(started); took < tc.idle {
				t.Errorf("closed after %v, before the idle_timeout of %v", took, tc.idle)
			}
		})
	}
}

// halvedConn sends what is written in two parts with a pause between, while
// split is set.
type halvedConn struct {
	net.Conn
	split atomic.Bool
	at    int // the length of the first part
}

func (c *halvedConn) Write(p []byte) (int, error) {
	if !c.split.Load() || len(p) <= c.at {
		return c.Conn.Write(p)
	}
	n, err := c.Conn.Write(p[:c.at])
	if err != nil {
		return n, err
	}
	// Not synchronisation: the server's timer is to tick in the middle.
	time.Sleep(3 * cadenceInterval)
	m, err := c.Conn.Write(p[c.at:])
	return n + m, err
}

// A tick that falls due while a message is arriving loses none of it, whether
// it is the message's length or the TLS record that carries it that is cut.
func TestMessageArrivingAcrossATickIsReadWhole(t *testing.T) {
	ca := newTestCA(t)
	for _, overTLS := range []bool{false, true} {
		for _, at := range []int{1, 3, 7} {
			name := map[bool]string{false: "plaintext", true: "TLS"}[overTLS]
			t.Run(name+"/cut after "+strconv.Itoa(at), func(t *testing.T) {
				cfg := localCommitConfig(t, false, false)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("Listen: %v", err)
				}
				defer func() { _ = listener.Close() }()
				dialed, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatalf("Dial: %v", err)
				}
				server, err := listener.Accept()
				if err != nil {
					t.Fatalf("Accept: %v", err)
				}
				halved := &halvedConn{Conn: dialed, at: at}
				var client net.Conn = halved
				if overTLS {
					serverTLS := &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "server", "localhost")}, MinVersion: tls.VersionTLS13}
					server = tls.Server(server, serverTLS)
					client = tls.Client(halved, &tls.Config{RootCAs: ca.pool, ServerName: "localhost", MinVersion: tls.VersionTLS13})
				}
				if err := client.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
					t.Fatalf("SetDeadline: %v", err)
				}
				handler := NewHandlerWithContext(t.Context(), server, cfg, nil)
				handler.commitInterval = cadenceInterval
				var done sync.WaitGroup
				done.Go(handler.Handle)
				defer done.Wait()
				// Runs before the wait, so that a failure does not hang.
				defer func() { _ = dialed.Close() }()

				proc := protocol.NewProcessor(client, client)
				send := func(msg *pb.ClientMessage) {
					t.Helper()
					if err := proc.WriteClientMessage(msg); err != nil {
						t.Fatalf("WriteClientMessage: %v", err)
					}
				}
				read := func() *pb.ServerMessage {
					t.Helper()
					reply, err := proc.ReadServerMessage()
					if err != nil {
						t.Fatalf("ReadServerMessage: %v", err)
					}
					return reply
				}
				send(acceptFrom("alice", true))
				read()
				send(bufferOf("ttyout", 1))
				halved.split.Store(true)
				send(bufferOf("ttyout", 2))
				halved.split.Store(false)
				send(exitOf(0, ""))
				for {
					reply := read()
					if reply.GetCommitPoint() == nil {
						t.Fatalf("reply = %v, want a commit_point", reply)
					}
					if protocol.DelayDuration(reply.GetCommitPoint()) == 3*time.Microsecond {
						break
					}
				}
				timing, err := filepath.Glob(filepath.Join(cfg.LocalStorage.LogDirectory, "alice", "*", "*", "*", "timing"))
				if err != nil || len(timing) != 1 {
					t.Fatalf("timing = %v, %v; want one", timing, err)
				}
				got, err := os.ReadFile(timing[0])
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				if want := "4 0.000001000 5\n4 0.000002000 5\n"; string(got) != want {
					t.Errorf("timing = %q, want %q", got, want)
				}
			})
		}
	}
}

// timedOutConn fails every read made under a read deadline at once, with a
// timeout long before the deadline, as an expired bound of the server's does.
type timedOutConn struct {
	net.Conn
	bounded atomic.Bool
}

func (c *timedOutConn) SetReadDeadline(t time.Time) error {
	c.bounded.Store(!t.IsZero())
	return nil
}

func (c *timedOutConn) Read(p []byte) (int, error) {
	if c.bounded.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Read(p)
}

// A read deadline that is not the timer's ends the connection, as it does
// without a timer, and is not waited on again and again.
func TestReadTimeoutThatIsNotATickEndsTheConnection(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	if err := clientConn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	conn := &timedOutConn{Conn: serverConn}
	handler := NewHandlerWithContext(t.Context(), conn, localCommitConfig(t, false, false), nil)
	handler.commitInterval = time.Hour
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		handler.Handle()
	}()
	client := protocol.NewProcessor(clientConn, clientConn)
	if err := client.WriteClientMessage(acceptFrom("alice", true)); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	if _, err := client.ReadServerMessage(); err != nil {
		t.Fatalf("ReadServerMessage: %v", err)
	}
	// The record starts the timer, whose deadline the next read is made under.
	if err := client.WriteClientMessage(bufferOf("ttyout", 1)); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not return")
	}
}

// overtakenConn lets the server be shut down while the deadline of the timer is
// being set, so that the deadline of the shutdown is set first and replaced.
type overtakenConn struct {
	net.Conn
	shutDown func()
	woken    chan struct{} // the shutdown has set its deadline
	once     sync.Once
}

func (c *overtakenConn) SetReadDeadline(t time.Time) error {
	switch until := time.Until(t); {
	case t.IsZero():
	case until > 30*time.Minute: // the timer's
		c.shutDown()
		<-c.woken
	case until <= 0:
		defer c.once.Do(func() { close(c.woken) })
	}
	return c.Conn.SetReadDeadline(t)
}

// Shutdown reaches a handler also when it lands just before the timer's deadline
// replaces the one that it set, which would otherwise be waited out.
func TestShutdownThatLandsAsTheTimerDeadlineIsSetIsNotMissed(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	if err := clientConn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	ctx, shutDown := context.WithCancel(t.Context())
	defer shutDown()
	conn := &overtakenConn{Conn: serverConn, shutDown: shutDown, woken: make(chan struct{})}
	handler := NewHandlerWithContext(ctx, conn, localCommitConfig(t, false, false), nil)
	handler.commitInterval = time.Hour
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		handler.Handle()
	}()
	// Releases a handler that missed the shutdown.
	defer func() { <-returned }()
	defer func() { _ = clientConn.Close() }()
	client := protocol.NewProcessor(clientConn, clientConn)
	if err := client.WriteClientMessage(acceptFrom("alice", true)); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	if _, err := client.ReadServerMessage(); err != nil {
		t.Fatalf("ReadServerMessage: %v", err)
	}
	// The record starts the timer, whose deadline the next read is made under.
	if err := client.WriteClientMessage(bufferOf("ttyout", 1)); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	for {
		reply, err := client.ReadServerMessage()
		if err != nil {
			t.Fatalf("no shutdown message: %v", err)
		}
		if reply.GetError() != "" {
			break
		}
	}
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not return")
	}
}

// commitFails is a session that stores records and cannot make them durable.
type commitFails struct{ mockSessionHandler }

func (s *commitFails) Commit() error { return errors.New("injected sync failure") }

// A commit_point is not sent for what could not be made durable, and the
// connection ends with the reason.
func TestCommitFailureEndsTheSession(t *testing.T) {
	session := &commitFails{}
	session.HandleClientFn = func(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
		if msg.GetAcceptMsg() != nil {
			return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}}, nil
		}
		return nil, nil
	}
	session.CloseFn = func() error { return nil }
	lh := startHandler(t, templatedLocalConfig(t), func(h *Handler) {
		h.commitInterval = testTick
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return session, nil
		}
	})
	lh.send(t, acceptFrom("alice", true))
	lh.reply(t)
	lh.send(t, bufferOf("ttyout", 1))
	if reply := lh.reply(t); reply.GetError() != "Internal Server Error" {
		t.Fatalf("reply = %v, want the error", reply)
	}
	lh.expectClosed(t)
	lh.expectReturned(t)
}

// A client that does not take a commit_point holds the shutdown for one write
// bound, not for server_timeout.
func TestShutdownDoesNotWaitForAnUnreadPeriodicCommitPoint(t *testing.T) {
	cfg := localCommitConfig(t, false, false)
	cfg.Server.ServerTimeout = time.Minute
	lh, shutDown := shutDownable(t, cfg, func(h *Handler) { h.commitInterval = testTick })
	lh.send(t, acceptFrom("alice", true))
	lh.reply(t)
	lh.send(t, bufferOf("ttyout", 1))
	// Not synchronisation: whether the commit_point is being written by now or
	// not, the shutdown is not to be held up.
	time.Sleep(10 * testTick)
	started := time.Now()
	shutDown()
	lh.expectReturned(t)
	if took := time.Since(started); took > shutdownWriteTimeout*3/2 {
		t.Errorf("the handler took %v to return, want about %v", took, shutdownWriteTimeout)
	}
}
