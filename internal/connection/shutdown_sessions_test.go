// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/metrics"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// requireNoFailureLogged fails if the daemon log holds anything at ERROR.
func requireNoFailureLogged(t *testing.T, log func() []string) {
	t.Helper()
	for _, line := range log() {
		if strings.Contains(line, `"level":"ERROR"`) {
			t.Errorf("logged as a failure: %s", line)
		}
	}
}

// writeStarted says when the handler begins each write.
type writeStarted struct {
	net.Conn
	started chan struct{}
}

func (c writeStarted) Write(p []byte) (int, error) {
	c.started <- struct{}{}
	return c.Conn.Write(p)
}

// A peer that has stopped reading holds the handler in a write. Shutdown cuts
// that off, the session is closed all the same, and nothing has failed.
func TestShutdownReleasesAHandlerBlockedInAWrite(t *testing.T) {
	for name, serverTimeout := range map[string]time.Duration{"no server_timeout": 0, "server_timeout": time.Hour} {
		t.Run(name, func(t *testing.T) {
			log := daemonLog(t)
			cfg := templatedLocalConfig(t)
			cfg.Server.ServerTimeout = serverTimeout
			before := countSessions()

			clientConn, serverConn := net.Pipe()
			t.Cleanup(func() { _ = clientConn.Close() })
			registry := sessions.NewRegistry()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			conn := writeStarted{Conn: serverConn, started: make(chan struct{}, 8)}
			h := NewHandlerWithContext(ctx, conn, cfg, registry)
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.Handle()
			}()
			// The handler reads the AcceptMessage and then writes a log_id that
			// is never taken.
			frame := frames(t, acceptFrom("alice", true))
			if _, err := clientConn.Write(frame); err != nil {
				t.Fatalf("Write: %v", err)
			}
			<-conn.started
			if n := registry.Len(); n != 1 {
				t.Fatalf("registry holds %d sessions, want 1", n)
			}

			cancel()
			requireDone(t, done, "the handler is still blocked writing to a peer that does not read")
			if n := registry.Len(); n != 0 {
				t.Errorf("registry holds %d sessions", n)
			}
			if got := countSessions().active; got != before.active {
				t.Errorf("active sessions = %d, want %d", got, before.active)
			}
			requireNoFailureLogged(t, log)
		})
	}
}

// The deadline set when the shutdown began must not have run out on the answer
// to a message that took longer than it to store.
func TestShutdownStillAnswersAMessageThatWasSlowToStore(t *testing.T) {
	var shutDown context.CancelFunc
	session := &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
		shutDown()
		// The time under test, not a wait for another goroutine.
		time.Sleep(shutdownWriteTimeout + 200*time.Millisecond)
		return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}}, nil
	}}
	lh, cancel := shutDownable(t, templatedLocalConfig(t), func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return session, nil
		}
	})
	shutDown = cancel

	lh.send(t, acceptFrom("alice", true))
	if got := lh.reply(t).GetLogId(); got != "stored" {
		t.Fatalf("log_id = %q, want %q", got, "stored")
	}
}

// Only a failure that the shutdown caused goes uncounted: a store that fails
// while the server is stopping is still an error.
func TestShutdownCountsOnlyFailuresItDidNotCause(t *testing.T) {
	for name, tc := range map[string]struct {
		err   error
		count int64
	}{
		"cancelled by the shutdown": {err: context.Canceled},
		"disk full":                 {err: syscall.ENOSPC, count: 1},
	} {
		t.Run(name, func(t *testing.T) {
			log := daemonLog(t)
			var shutDown context.CancelFunc
			session := &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
				shutDown()
				return nil, tc.err
			}}
			lh, cancel := shutDownable(t, templatedLocalConfig(t), func(h *Handler) {
				h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
					return session, nil
				}
			})
			shutDown = cancel
			before := metrics.Global.GetMessageErrors()

			lh.send(t, acceptFrom("alice", true))
			if got := lh.reply(t).GetError(); got != logsrvclient.ShutdownReason {
				t.Errorf("error = %q, want %q", got, logsrvclient.ShutdownReason)
			}
			lh.expectReturned(t)
			if got := metrics.Global.GetMessageErrors() - before; got != tc.count {
				t.Errorf("message errors counted = %d, want %d", got, tc.count)
			}
			logged := strings.Contains(strings.Join(log(), "\n"), `"level":"ERROR","msg":"Error processing message"`)
			if logged != (tc.count > 0) {
				t.Errorf("logged at ERROR = %v, want %v", logged, tc.count > 0)
			}
		})
	}
}

// backgroundMock stands in for a relay session, whose runner outlives Close.
type backgroundMock struct {
	*mockSessionHandler
	waiting, release chan struct{}
}

func (backgroundMock) IsDone() bool { return false }

func (m backgroundMock) Wait() {
	close(m.waiting)
	<-m.release
}

func startWithBackgroundSession(t *testing.T) (*liveHandler, context.CancelFunc, backgroundMock) {
	t.Helper()
	session := backgroundMock{
		mockSessionHandler: &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
			return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "id"}}, nil
		}},
		waiting: make(chan struct{}),
		release: make(chan struct{}),
	}
	lh, cancel := shutDownable(t, templatedLocalConfig(t), func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return session, nil
		}
	})
	lh.send(t, acceptFrom("alice", true))
	lh.reply(t)
	return lh, cancel, session
}

func TestShutdownWaitsForASessionsBackgroundWork(t *testing.T) {
	lh, shutDown, session := startWithBackgroundSession(t)
	shutDown()
	if got := lh.reply(t).GetError(); got != logsrvclient.ShutdownReason {
		t.Fatalf("error = %q, want %q", got, logsrvclient.ShutdownReason)
	}
	select {
	case <-session.waiting:
	case <-lh.done:
		t.Fatal("handler returned without waiting for the session's background work")
	}
	select {
	case <-lh.done:
		t.Fatal("handler returned while the session's background work was running")
	default:
	}
	close(session.release)
	lh.expectReturned(t)
}

// A client going away leaves the background work to carry on by itself.
func TestDisconnectDoesNotWaitForASessionsBackgroundWork(t *testing.T) {
	lh, _, session := startWithBackgroundSession(t)
	defer close(session.release)
	if err := lh.conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-lh.done:
	case <-session.waiting:
		t.Fatal("handler waits for background work without a shutdown")
	}
}

// A relay session has left the registry by the time its handler returns.
func TestShutdownLeavesNoRelaySessionRegistered(t *testing.T) {
	for name, expectIobufs := range map[string]bool{"I/O session": true, "event-only": false} {
		t.Run(name, func(t *testing.T) {
			before := countSessions()
			lh, shutDown := shutDownable(t, relayConfig(t.TempDir(), false), nil)
			lh.send(t, acceptFrom("alice", expectIobufs))
			if expectIobufs {
				lh.reply(t)
			}
			// A pipe write returns once it is read, so the message before it
			// has been dealt with.
			if _, err := lh.conn.Write([]byte{0}); err != nil {
				t.Fatalf("Write: %v", err)
			}

			shutDown()
			requireShutdownNotice(t, lh)
			if n := lh.registry.Len(); n != 0 {
				t.Errorf("registry holds %d sessions", n)
			}
			if got := countSessions().active; got != before.active {
				t.Errorf("active sessions = %d, want %d", got, before.active)
			}
		})
	}
}

// selfSigned returns a certificate for 127.0.0.1 and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// serveOneTLS runs a Handler over a real TLS connection and returns the peer's
// end of it, still to be handshaken.
func serveOneTLS(t *testing.T, cfg *config.Config) (*net.TCPConn, *x509.CertPool, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	cert, roots := selfSigned(t)
	conn := tls.Server(accepted, &tls.Config{Certificates: []tls.Certificate{cert}})
	h := NewHandlerWithContext(t.Context(), conn, cfg, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Handle()
	}()
	tcp, ok := peer.(*net.TCPConn)
	if !ok {
		t.Fatalf("dialled a %T", peer)
	}
	return tcp, roots, done
}

// A peer that times out or walks away is its own affair, not an error of the
// server's, though a failed handshake is still counted and warned about.
func TestAbandonedTLSConnectionIsNotAServerError(t *testing.T) {
	t.Run("silent until the handshake times out", func(t *testing.T) {
		log := daemonLog(t)
		cfg := templatedLocalConfig(t)
		cfg.Server.ServerTimeout = 50 * time.Millisecond
		before := metrics.Global.GetFailedConnections()

		_, _, done := serveOneTLS(t, cfg)
		requireDone(t, done, "handshake did not time out")
		if got := metrics.Global.GetFailedConnections() - before; got != 1 {
			t.Errorf("failed connections counted = %d, want 1", got)
		}
		if !strings.Contains(strings.Join(log(), "\n"), `"level":"WARN","msg":"TLS handshake failed"`) {
			t.Error("the failed handshake was not reported")
		}
		requireNoFailureLogged(t, log)
	})

	t.Run("reset after the handshake", func(t *testing.T) {
		log := daemonLog(t)
		peer, roots, done := serveOneTLS(t, templatedLocalConfig(t))
		client := tls.Client(peer, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
		if err := client.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		// Reset, not close: the server's close_notify then has nowhere to go.
		if err := peer.SetLinger(0); err != nil {
			t.Fatalf("SetLinger: %v", err)
		}
		if err := peer.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		requireDone(t, done, "handler did not notice the reset")
		requireNoFailureLogged(t, log)
	})
}

// A connection accepted as the shutdown begins gets a handler whose context is
// cancelled already.
func TestHandlerStartedDuringShutdownReturnsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"plaintext": func(c net.Conn) net.Conn { return c },
		"TLS": func(c net.Conn) net.Conn {
			cert, _ := selfSigned(t)
			return tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := daemonLog(t)
			clientConn, serverConn := net.Pipe()
			// The peer takes whatever it is told and sends nothing.
			drained := make(chan struct{})
			go func() {
				defer close(drained)
				_, _ = io.Copy(io.Discard, clientConn)
			}()
			defer func() {
				_ = clientConn.Close()
				<-drained
			}()
			before := metrics.Global.GetFailedConnections()
			done := make(chan struct{})
			go func() {
				defer close(done)
				NewHandlerWithContext(ctx, wrap(serverConn), templatedLocalConfig(t), nil).Handle()
			}()
			requireDone(t, done, "handler did not return")
			if got := metrics.Global.GetFailedConnections() - before; got != 0 {
				t.Errorf("failed connections counted = %d, want 0", got)
			}
			requireNoFailureLogged(t, log)
		})
	}
}

type failingClose struct {
	net.Conn
	err error
}

func (c failingClose) Close() error { return errors.Join(c.err, c.Conn.Close()) }

// Only the errors that say the peer is gone are quiet.
func TestCloseErrorsKeepTheirLevel(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		logged bool
	}{
		"already closed":    {err: net.ErrClosed},
		"closed pipe":       {err: io.ErrClosedPipe},
		"broken pipe":       {err: &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}},
		"connection reset":  {err: &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.ECONNRESET)}},
		"deadline exceeded": {err: &net.OpError{Op: "write", Err: os.ErrDeadlineExceeded}},
		"timed out":         {err: &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.ETIMEDOUT)}},
		"input/output":      {err: syscall.EIO, logged: true},
		"bad descriptor":    {err: &net.OpError{Op: "close", Err: os.NewSyscallError("close", syscall.EBADF)}, logged: true},
	} {
		t.Run(name, func(t *testing.T) {
			log := daemonLog(t)
			clientConn, serverConn := net.Pipe()
			h := NewHandler(failingClose{serverConn, tc.err}, templatedLocalConfig(t))
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.Handle()
			}()
			if err := clientConn.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			requireDone(t, done, "handler did not return")
			logged := strings.Contains(strings.Join(log(), "\n"), `"level":"ERROR","msg":"Failed to close processor"`)
			if logged != tc.logged {
				t.Errorf("logged at ERROR = %v, want %v", logged, tc.logged)
			}
		})
	}
}
