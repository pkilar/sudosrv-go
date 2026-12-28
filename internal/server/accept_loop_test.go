package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
)

// acceptStep is one result of a scriptedListener's Accept.
type acceptStep struct {
	conn net.Conn
	err  error
}

// scriptedListener returns the scripted results in turn, noting when each was
// asked for, and then reports itself closed.
type scriptedListener struct {
	mu    sync.Mutex
	steps []acceptStep
	calls []time.Time
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, time.Now())
	if len(l.steps) == 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed}
	}
	step := l.steps[0]
	l.steps = l.steps[1:]
	return step.conn, step.err
}

func (l *scriptedListener) Close() error   { return nil }
func (l *scriptedListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func (l *scriptedListener) callTimes() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.calls...)
}

func newIdleServer(t *testing.T) *Server {
	t.Helper()
	srv, err := NewServer(&config.Config{
		Server:       config.ServerConfig{Mode: "local", ServerID: "test"},
		LocalStorage: config.LocalStorageConfig{LogDirectory: t.TempDir(), IologMode: 0o600},
	}, "", new(slog.LevelVar))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() {
		srv.cancel()
		srv.waitGroup.Wait()
	})
	return srv
}

// runAcceptLoop runs the loop on listener and returns a channel closed when it
// returns.
func runAcceptLoop(srv *Server, listener net.Listener) <-chan struct{} {
	done := make(chan struct{})
	srv.waitGroup.Go(func() {
		defer close(done)
		srv.acceptLoop(listener)
	})
	return done
}

func waitForReturn(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the accept loop did not return")
	}
}

// Closing a listener ends its accept loop, and counts as no failed connection.
func TestAcceptLoopEndsWhenItsListenerIsClosed(t *testing.T) {
	cert, key := generateSelfSignedCert(t)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	for _, kind := range []string{"plaintext", "TLS"} {
		t.Run(kind, func(t *testing.T) {
			srv := newIdleServer(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			if kind == "TLS" {
				listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{pair}})
			}
			before := metrics.Global.GetFailedConnections()
			done := runAcceptLoop(srv, listener)

			if err := listener.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			waitForReturn(t, done)
			if got := metrics.Global.GetFailedConnections() - before; got != 0 {
				t.Errorf("failed connections rose by %d", got)
			}
		})
	}
}

// The listener a reload removes must stop being polled.
func TestReload_RemovedListenerCountsNoFailedConnections(t *testing.T) {
	oldAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	body := func(addr string) string {
		return fmt.Sprintf("server:\n  listen_address: %q\nlocal_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n",
			addr, t.TempDir())
	}
	srv, _, configPath := startFromBody(t, body(oldAddr))
	before := metrics.Global.GetFailedConnections()

	for range 3 {
		writeFile(t, configPath, []byte(body(fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)))))
		srv.reload()
		writeFile(t, configPath, []byte(body(oldAddr)))
		srv.reload()
	}
	// Nothing signals that a failure is not coming, so watch for a while.
	time.Sleep(300 * time.Millisecond)

	if got := metrics.Global.GetFailedConnections() - before; got != 0 {
		t.Errorf("failed connections rose by %d with no client connecting", got)
	}
}

// Other Accept errors may pass, so the loop retries them, counts each and then
// serves the connection that follows.
func TestAcceptLoopRetriesTransientErrors(t *testing.T) {
	srv := newIdleServer(t)
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	exhausted := acceptStep{err: &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}}
	// Seven failures take the delay to 320ms; the one after the success must
	// start again from the bottom.
	steps := []acceptStep{}
	for range 7 {
		steps = append(steps, exhausted)
	}
	steps = append(steps, acceptStep{conn: server}, exhausted, acceptStep{err: errors.New("unclassified")})
	listener := &scriptedListener{steps: steps}
	before := metrics.Global.GetFailedConnections()

	done := runAcceptLoop(srv, listener)
	waitForReturn(t, done)

	if got := metrics.Global.GetFailedConnections() - before; got != 9 {
		t.Errorf("failed connections rose by %d, want 9", got)
	}
	calls := listener.callTimes()
	if len(calls) != len(steps)+1 {
		t.Fatalf("Accept called %d times, want %d", len(calls), len(steps)+1)
	}
	if waited, want := calls[7].Sub(calls[0]), 635*time.Millisecond; waited < want {
		t.Errorf("seven failures were retried within %v, want at least %v of backoff", waited, want)
	}
	if waited := calls[9].Sub(calls[8]); waited >= 320*time.Millisecond {
		t.Errorf("first retry after a success waited %v, want the delay reset", waited)
	}

	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	accepted := testClient{conn: client, proc: protocol.NewProcessor(client, client)}
	if reply := accepted.exchange(t, helloMessage()); reply.GetHello() == nil {
		t.Errorf("reply = %v, want a ServerHello", reply)
	}
}

// Shutdown must not wait out a retry delay.
func TestAcceptLoopStopsDuringBackoffOnShutdown(t *testing.T) {
	srv := newIdleServer(t)
	steps := make([]acceptStep, 1000)
	for i := range steps {
		steps[i] = acceptStep{err: syscall.ECONNABORTED}
	}
	listener := &scriptedListener{steps: steps}
	done := runAcceptLoop(srv, listener)

	srv.cancel()

	waitForReturn(t, done)
}

func TestNextAcceptRetryDelay(t *testing.T) {
	var delay time.Duration
	var got []time.Duration
	for range 10 {
		delay = nextAcceptRetryDelay(delay)
		got = append(got, delay)
	}
	ms := time.Millisecond
	want := []time.Duration{5 * ms, 10 * ms, 20 * ms, 40 * ms, 80 * ms, 160 * ms, 320 * ms, 640 * ms, time.Second, time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("delay %d = %v, want %v", i+1, got[i], want[i])
		}
	}
}
