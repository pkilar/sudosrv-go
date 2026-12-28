package server

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// shortTimeout is the server_timeout of these tests: long enough for a
// handshake and a few messages under the race detector.
const shortTimeout = time.Second

// startBoundedServer serves one plaintext and one TLS listener with a single
// connection slot, so that a slot still held shows up at once.
func startBoundedServer(t *testing.T, serverTimeout, idleTimeout time.Duration) (plain, secure string, roots *tls.Config) {
	t.Helper()
	certPath, keyPath := generateSelfSignedCert(t)
	srv := newTestServer(t, &config.Config{
		Server: config.ServerConfig{
			Mode:             "local",
			ServerID:         "test",
			ListenAddress:    "127.0.0.1:0",
			ListenAddressTLS: "127.0.0.1:0",
			TLSCertFile:      certPath,
			TLSKeyFile:       keyPath,
			ServerTimeout:    serverTimeout,
			IdleTimeout:      idleTimeout,
			MaxConnections:   1,
		},
		LocalStorage: config.LocalStorageConfig{LogDirectory: t.TempDir(), IologMode: 0o600},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { shutdown(srv) })
	for _, l := range srv.listeners {
		if l.isTLS {
			secure = l.ln.Addr().String()
		} else {
			plain = l.ln.Addr().String()
		}
	}
	return plain, secure, &tls.Config{RootCAs: serverRoots(t, certPath), ServerName: "localhost"}
}

func dialPlain(t *testing.T, addr string) testClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	return testClient{conn: conn, proc: protocol.NewProcessor(conn, conn)}
}

func dialSecure(t *testing.T, addr string, tc *tls.Config) testClient {
	t.Helper()
	conn, err := dialTLSConn(t, addr, tc)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	return testClient{conn: conn, proc: protocol.NewProcessor(conn, conn)}
}

func (c testClient) send(t *testing.T, msg *pb.ClientMessage) {
	t.Helper()
	if err := c.proc.WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage(%T): %v", msg.Type, err)
	}
}

func (c testClient) write(t *testing.T, data []byte) {
	t.Helper()
	if _, err := c.conn.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
}

// waitForDisconnect reads until the server ends the connection.
func waitForDisconnect(t *testing.T, conn net.Conn) {
	t.Helper()
	_, err := io.Copy(io.Discard, conn)
	// A reset is a disconnect too: the server closed with data of ours unread.
	if err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the server did not disconnect: %v", err)
	}
}

// stillConnected fails if the server has ended the connection.
func stillConnected(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	_, err := conn.Read(make([]byte, 1))
	if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
		t.Fatalf("connection ended: read = %v, want a timeout", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
}

// useSlot proves the single connection slot is free by running a session in it.
func useSlot(t *testing.T, addr string) {
	t.Helper()
	// The handler releases its slot just after closing the connection, so allow
	// a moment for that.
	for deadline := time.Now().Add(10 * time.Second); ; {
		client := dialPlain(t, addr)
		err := client.proc.WriteClientMessage(helloMessage())
		if err == nil {
			_, err = client.proc.ReadServerMessage()
		}
		if err == nil {
			if reply := client.exchange(t, ioAccept("/bin/true")); reply.GetLogId() == "" {
				t.Fatalf("reply = %v, want a log_id", reply)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot was not freed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A peer that has not sent an Accept, Reject or Restart within server_timeout is
// disconnected, however it spends the time, and its slot is freed.
func TestPeersWithoutASessionAreDisconnected(t *testing.T) {
	alert := &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{Reason: "still here"}}}
	type peer func(t *testing.T, plain, secure string, tc *tls.Config) net.Conn
	cases := map[string]peer{
		"plaintext, silent": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			return dialPlain(t, plain).conn
		},
		"plaintext, half a length prefix": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			c := dialPlain(t, plain)
			c.write(t, []byte{0, 0})
			return c.conn
		},
		"plaintext, length prefix only": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			c := dialPlain(t, plain)
			c.write(t, []byte{0, 0x20, 0, 0})
			return c.conn
		},
		"plaintext, stalls after the hello": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			c := dialPlain(t, plain)
			c.exchange(t, helloMessage())
			return c.conn
		},
		"plaintext, hello and alerts but no session": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			c := dialPlain(t, plain)
			c.exchange(t, helloMessage())
			// The first alert completes the exchange, so the server may be gone
			// before the later ones are written.
			for range 3 {
				_ = c.proc.WriteClientMessage(alert)
				time.Sleep(shortTimeout / 5)
			}
			return c.conn
		},
		"plaintext, never stops talking": func(t *testing.T, plain, _ string, _ *tls.Config) net.Conn {
			c := dialPlain(t, plain)
			c.exchange(t, helloMessage())
			// Sends until the server is gone, so that the bound runs out while the
			// handler is busy rather than waiting.
			for c.proc.WriteClientMessage(alert) == nil {
				time.Sleep(time.Millisecond)
			}
			return c.conn
		},
		"TLS, no handshake": func(t *testing.T, _, secure string, _ *tls.Config) net.Conn {
			return dialPlain(t, secure).conn
		},
		"TLS, stalls after the handshake": func(t *testing.T, _, secure string, tc *tls.Config) net.Conn {
			return dialSecure(t, secure, tc).conn
		},
		"TLS, stalls after the hello": func(t *testing.T, _, secure string, tc *tls.Config) net.Conn {
			c := dialSecure(t, secure, tc)
			c.exchange(t, helloMessage())
			return c.conn
		},
	}
	// A lone alert is a complete exchange, so a peer that sends one is
	// disconnected by the protocol, without waiting for the bound.
	endedByProtocol := map[string]bool{
		"plaintext, hello and alerts but no session": true,
		"plaintext, never stops talking":             true,
	}
	// An idle_timeout far longer than server_timeout must not lift the bound,
	// although the handler then sets a read deadline of its own before reading.
	for idleName, idle := range map[string]time.Duration{"no idle_timeout": 0, "long idle_timeout": time.Hour} {
		for name, connect := range cases {
			t.Run(idleName+"/"+name, func(t *testing.T) {
				t.Parallel()
				plain, secure, tc := startBoundedServer(t, shortTimeout, idle)
				start := time.Now()

				waitForDisconnect(t, connect(t, plain, secure, tc))

				if waited := time.Since(start); waited < shortTimeout && !endedByProtocol[name] {
					t.Errorf("disconnected after %v, before server_timeout", waited)
				}
				useSlot(t, plain)
			})
		}
	}
}

// The operator is told why a connection was closed, and closing it is not then
// reported as a failure of its own.
func TestDisconnectingASilentPeerIsExplained(t *testing.T) {
	logs := captureAllLogs(t)
	plain, secure, tc := startBoundedServer(t, shortTimeout, 0)
	c := dialSecure(t, secure, tc)
	c.exchange(t, helloMessage())

	waitForDisconnect(t, c.conn)
	useSlot(t, plain)

	output := logs.String()
	if !strings.Contains(output, "within server_timeout") {
		t.Errorf("the disconnection was not explained:\n%s", output)
	}
	if strings.Contains(output, "Failed to close") {
		t.Errorf("closing the connection failed:\n%s", output)
	}
}

// Once a session is established the connection may be silent for as long as it
// likes: sudo kills the command of a session that is dropped.
func TestEstablishedSessionsOutliveServerTimeout(t *testing.T) {
	ttyout := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("still recording\n"),
	}}}
	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}
	eventOnly := ioAccept("/bin/true")
	eventOnly.GetAcceptMsg().ExpectIobufs = false
	reject := &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000000},
		Reason:     "not allowed",
		InfoMsgs:   ioAccept("/bin/true").GetAcceptMsg().InfoMsgs,
	}}}
	idleWait := shortTimeout * 5 / 2

	// finishIO shows the session still records and is acknowledged.
	finishIO := func(t *testing.T, c testClient) {
		t.Helper()
		c.send(t, ttyout)
		if reply := c.exchange(t, exit); reply.GetCommitPoint() == nil {
			t.Errorf("reply to ExitMessage = %v, want a commit_point", reply)
		}
	}

	for name, idle := range map[string]time.Duration{"no idle_timeout": 0, "long idle_timeout": time.Hour} {
		t.Run(name+"/accept", func(t *testing.T) {
			t.Parallel()
			plain, _, _ := startBoundedServer(t, shortTimeout, idle)
			c := dialPlain(t, plain)
			c.exchange(t, helloMessage())
			c.exchange(t, ioAccept("/bin/sh"))
			time.Sleep(idleWait)
			stillConnected(t, c.conn)
			finishIO(t, c)
		})
		t.Run(name+"/accept over TLS", func(t *testing.T) {
			t.Parallel()
			_, secure, tc := startBoundedServer(t, shortTimeout, idle)
			c := dialSecure(t, secure, tc)
			c.exchange(t, helloMessage())
			c.exchange(t, ioAccept("/bin/sh"))
			time.Sleep(idleWait)
			stillConnected(t, c.conn)
			finishIO(t, c)
		})
	}
	t.Run("accept without I/O logging", func(t *testing.T) {
		t.Parallel()
		plain, _, _ := startBoundedServer(t, shortTimeout, 0)
		c := dialPlain(t, plain)
		c.exchange(t, helloMessage())
		c.send(t, eventOnly)
		time.Sleep(idleWait)
		stillConnected(t, c.conn)
	})
	t.Run("reject", func(t *testing.T) {
		t.Parallel()
		plain, _, _ := startBoundedServer(t, shortTimeout, 0)
		c := dialPlain(t, plain)
		c.exchange(t, helloMessage())
		c.send(t, reject)
		// A lone reject is a complete exchange: the server ends the connection
		// itself once the record is stored, and the slot is free again.
		waitForDisconnect(t, c.conn)
		useSlot(t, plain)
	})
	t.Run("restart", func(t *testing.T) {
		t.Parallel()
		plain, _, _ := startBoundedServer(t, shortTimeout, 0)
		first := dialPlain(t, plain)
		first.exchange(t, helloMessage())
		logID := first.exchange(t, ioAccept("/bin/sh")).GetLogId()
		first.send(t, ttyout)
		tcpConn, ok := first.conn.(*net.TCPConn)
		if !ok {
			t.Fatalf("dialed %T, want *net.TCPConn", first.conn)
		}
		if err := tcpConn.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		waitForDisconnect(t, first.conn)

		var c testClient
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			c = dialPlain(t, plain)
			err := c.proc.WriteClientMessage(helloMessage())
			if err == nil {
				_, err = c.proc.ReadServerMessage()
			}
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no slot for the restart: %v", err)
			}
		}
		reply := c.exchange(t, &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
			LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: 1},
		}}})
		if reply.GetLogId() == "" {
			t.Fatalf("reply to RestartMessage = %v, want a log_id", reply)
		}
		time.Sleep(idleWait)
		stillConnected(t, c.conn)
		finishIO(t, c)
	})
}

func TestZeroServerTimeoutDisablesTheBound(t *testing.T) {
	plain, _, _ := startBoundedServer(t, 0, 0)
	c := dialPlain(t, plain)
	time.Sleep(200 * time.Millisecond)
	stillConnected(t, c.conn)
}

// The bound and the first message race. A message that got through settles it
// whether the timer acted before or after; a bound that ran out on a peer that
// sent none cannot be re-armed by a later read deadline.
func TestPreSessionConnSettlesOnce(t *testing.T) {
	accept := ioAccept("/bin/true")
	newConn := func(t *testing.T) (*preSessionConn, net.Conn) {
		t.Helper()
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		return &preSessionConn{Conn: server}, client
	}
	// readOne reads a byte the peer sends after a deadline has been set.
	readOne := func(t *testing.T, c *preSessionConn, peer net.Conn, set func(time.Time) error) error {
		t.Helper()
		if err := set(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
		go func() {
			_ = peer.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = peer.Write([]byte{1})
		}()
		_, err := c.Read(make([]byte, 1))
		return err
	}

	t.Run("message first", func(t *testing.T) {
		c, peer := newConn(t)
		c.arm(time.Hour)
		c.ObserveClientMessage(accept)
		c.expire(time.Hour) // a timer that had already fired
		if err := readOne(t, c, peer, c.SetReadDeadline); err != nil {
			t.Errorf("read after establishment: %v", err)
		}
	})
	// The timer fired while a message already read was being decoded. The
	// handler admits that session, so it must not lose its connection.
	t.Run("timer first, message already read", func(t *testing.T) {
		c, peer := newConn(t)
		c.arm(time.Hour)
		c.expire(time.Hour)
		c.ObserveClientMessage(accept)
		if err := readOne(t, c, peer, c.SetReadDeadline); err != nil {
			t.Errorf("read after establishment: %v", err)
		}
	})
	t.Run("bound ran out, no session message", func(t *testing.T) {
		c, peer := newConn(t)
		c.expire(time.Hour)
		c.ObserveClientMessage(helloMessage())
		for name, set := range map[string]func(time.Time) error{"SetReadDeadline": c.SetReadDeadline, "SetDeadline": c.SetDeadline} {
			err := readOne(t, c, peer, set)
			if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
				t.Errorf("read after %s: error = %v, want a timeout", name, err)
			}
		}
	})
}
