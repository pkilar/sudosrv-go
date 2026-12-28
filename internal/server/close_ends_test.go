// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/close_ends_test.go

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/connection"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// endSeen is a client's TCP connection that remembers reaching its end, which
// is how a close without close_notify looks from above TLS.
type endSeen struct {
	net.Conn
	ended atomic.Bool
}

func (c *endSeen) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.ended.Store(true)
	}
	return n, err
}

type closeClient struct {
	*tls.Conn
	raw *endSeen
}

func dialCloseClient(t *testing.T, addr, certPath string) closeClient {
	t.Helper()
	tcp, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	raw := &endSeen{Conn: tcp}
	pem, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("no certificate to trust")
	}
	conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if err := conn.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return closeClient{Conn: conn, raw: raw}
}

func (c closeClient) send(t *testing.T, msgs ...*pb.ClientMessage) {
	t.Helper()
	for _, m := range msgs {
		if err := logsrvclient.WriteMessage(c, m); err != nil {
			t.Fatalf("send %T: %v", m.Type, err)
		}
	}
}

func (c closeClient) reply(t *testing.T) *pb.ServerMessage {
	t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	data := make([]byte, binary.BigEndian.Uint32(head[:]))
	if _, err := io.ReadFull(c, data); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	msg := &pb.ServerMessage{}
	if err := proto.Unmarshal(data, msg); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	return msg
}

// answered reads what is left and reports whether the server ended the TLS
// session, and the last error message it sent.
func (c closeClient) answered(t *testing.T) (ended bool, told string) {
	t.Helper()
	var rest bytes.Buffer
	_, err := io.Copy(&rest, c)
	for rest.Len() >= 4 {
		msg := &pb.ServerMessage{}
		if proto.Unmarshal(rest.Next(int(binary.BigEndian.Uint32(rest.Next(4)))), msg) == nil && msg.GetError() != "" {
			told = msg.GetError()
		}
	}
	// io.Copy takes a close_notify and a bare end alike for success.
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("the server did not close: %v", err)
	}
	return err == nil && !c.raw.ended.Load(), told
}

// Every way a connection can end, and whether the client may take the close for
// an answer.
func TestWhichConnectionsEndTheTLSSession(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	hello := &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "test"}}}
	open := []*pb.ClientMessage{closeAccept("/bin/ls", true), closeOutput("out")}
	halfRecord := func(t *testing.T, c closeClient) {
		// The start of a TLS record, and then the end of the stream.
		if _, err := c.raw.Write([]byte{23, 3, 3, 0, 64, 1, 2, 3}); err != nil {
			t.Fatalf("write part of a record: %v", err)
		}
	}
	closeNotify := func(t *testing.T, c closeClient) {
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("end the TLS session: %v", err)
		}
	}
	finish := func(t *testing.T, c closeClient) {
		tcp, ok := c.raw.Conn.(*net.TCPConn)
		if !ok {
			t.Fatalf("not a TCP connection: %T", c.raw.Conn)
		}
		if err := tcp.CloseWrite(); err != nil {
			t.Fatalf("end the TCP stream: %v", err)
		}
	}
	tests := []struct {
		name string
		send []*pb.ClientMessage
		// then does what follows the messages; nil leaves it to the server.
		then func(*testing.T, closeClient)
		idle time.Duration
		// wait is the server_timeout, by which a session must be opened.
		wait time.Duration
		ends bool
		told string
	}{
		{name: "nothing sent, stream cut", then: finish},
		{name: "hello only, stream cut", send: []*pb.ClientMessage{hello}, then: finish},
		{name: "open session, stream cut", send: open, then: finish},
		{name: "open session, stream cut inside a record", send: open,
			then: func(t *testing.T, c closeClient) { halfRecord(t, c); finish(t, c) }},
		{name: "open event-only session, stream cut",
			send: []*pb.ClientMessage{closeAccept("/bin/ls", false)}, then: finish},
		{name: "open session, client ended the TLS session", send: open, then: closeNotify, ends: true},
		{name: "open event-only session, client ended the TLS session",
			send: []*pb.ClientMessage{closeAccept("/bin/ls", false)}, then: closeNotify, ends: true},
		{name: "open session, idle timeout", send: open, idle: 100 * time.Millisecond},
		{name: "no session within server_timeout", send: []*pb.ClientMessage{hello}, wait: 300 * time.Millisecond},
		{name: "message that cannot be read", send: open,
			then: func(t *testing.T, c closeClient) {
				if _, err := c.Write([]byte{0, 0, 0, 2, 0xff, 0xff}); err != nil {
					t.Fatalf("write: %v", err)
				}
			}},
		{name: "exit stored", send: []*pb.ClientMessage{open[0], open[1], closeExit()}, ends: true},
		{name: "event-only exit stored",
			send: []*pb.ClientMessage{closeAccept("/bin/ls", false), closeExit()}, ends: true},
		{name: "reject stored", send: []*pb.ClientMessage{closeReject("no")}, then: finish, ends: true},
		{name: "alert outside a session", send: []*pb.ClientMessage{closeAlert("a")}, then: finish, ends: true},
		{name: "refused message, told why",
			send: []*pb.ClientMessage{closeExit()}, ends: true, told: "state machine error"},
		{name: "shutdown, told why", send: open, ends: true, told: logsrvclient.ShutdownReason},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			srv := newTestServer(t, &config.Config{
				Server: config.ServerConfig{Mode: "local", ListenAddressTLS: "127.0.0.1:0",
					TLSCertFile: certPath, TLSKeyFile: keyPath, IdleTimeout: tt.idle, ServerTimeout: tt.wait},
				LocalStorage: config.LocalStorageConfig{LogDirectory: filepath.Join(dir, "logs"), IologMode: 0o600},
			})
			if tt.told == logsrvclient.ShutdownReason {
				// So that the commit point waited for below comes soon.
				srv.ctx = connection.WithCommitInterval(srv.ctx, 10*time.Millisecond)
			}
			if err := srv.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					srv.cancel()
					srv.gracefulShutdown(10 * time.Second)
				}
			})
			c := dialCloseClient(t, srv.listeners[0].ln.Addr().String(), certPath)
			c.send(t, tt.send...)
			if tt.then != nil {
				tt.then(t, c)
			}
			if tt.told == logsrvclient.ShutdownReason {
				c.reply(t) // the log_id
				c.reply(t) // the commit point: the session is running
				stopped = true
				srv.cancel()
				defer srv.gracefulShutdown(10 * time.Second)
			}
			ended, told := c.answered(t)
			if ended != tt.ends {
				t.Errorf("server ended the TLS session = %v, want %v", ended, tt.ends)
			}
			if told != tt.told {
				t.Errorf("error sent = %q, want %q", told, tt.told)
			}
		})
	}
}

// writeFault fails one write and counts those that follow it.
type writeFault struct {
	net.Conn
	arm    atomic.Bool
	failed atomic.Bool
	later  atomic.Int32
}

func (c *writeFault) Write(p []byte) (int, error) {
	if c.failed.Load() {
		c.later.Add(1)
	} else if c.arm.Load() {
		c.failed.Store(true)
		return 0, errors.New("injected write failure")
	}
	return c.Conn.Write(p)
}

// The message that says why is what answers a client. When it cannot be
// written, the end of the TLS session must not follow it: the client would read
// a close with nothing against what it sent.
func TestUnwrittenReplyLeavesTheTLSSessionOpen(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	// A port that refuses connections, for an upstream that cannot be reached.
	refusing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	unreachable := refusing.Addr().String()
	if err := refusing.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	for name, msg := range map[string]*pb.ClientMessage{
		"error message":   closeExit(),
		"refused reject":  closeReject("no"),
		"refused alert":   closeAlert("a"),
		"commit for exit": nil,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{
				Server:       config.ServerConfig{Mode: "local"},
				LocalStorage: config.LocalStorageConfig{LogDirectory: filepath.Join(dir, "logs"), IologMode: 0o600},
			}
			if name == "refused reject" || name == "refused alert" {
				cfg.Server.Mode = "relay"
				cfg.Relay = config.RelayConfig{UpstreamHost: unreachable, RequireUpstream: true,
					ConnectTimeout: time.Second, RelayCacheDirectory: t.TempDir(), ReconnectAttempts: 1,
					MaxReconnectInterval: time.Millisecond}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()
			fault := &writeFault{}
			done := make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				defer close(done)
				tcp, err := ln.Accept()
				if err != nil {
					t.Errorf("accept: %v", err)
					return
				}
				fault.Conn = tcp
				conn := tls.Server(&preSessionConn{Conn: fault}, &tls.Config{Certificates: []tls.Certificate{pair}})
				if err := conn.HandshakeContext(ctx); err != nil {
					t.Errorf("handshake: %v", err)
					return
				}
				connection.NewHandlerWithContext(ctx, conn, cfg, nil).Handle()
			}()
			c := dialCloseClient(t, ln.Addr().String(), certPath)
			// Past the handshake and its session tickets.
			c.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "test"}}})
			c.reply(t)
			if msg == nil {
				c.send(t, closeAccept("/bin/ls", true))
				c.reply(t)
				msg = closeExit()
			}
			fault.arm.Store(true)
			c.send(t, msg)
			ended, told := c.answered(t)
			<-done
			if !fault.failed.Load() {
				t.Fatal("no write was made to fail")
			}
			if ended || told != "" {
				t.Errorf("client read ended = %v, error = %q, want a severed connection", ended, told)
			}
			if n := fault.later.Load(); n != 0 {
				t.Errorf("%d writes after the failed one, want none", n)
			}
		})
	}
}

// A panic has answered nothing.
func TestRecoveredPanicSeversTheConnection(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	ctx := t.Context()
	go func() {
		defer close(done)
		tcp, err := ln.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		conn := tls.Server(tcp, &tls.Config{Certificates: []tls.Certificate{pair}})
		if err := conn.HandshakeContext(ctx); err != nil {
			t.Errorf("handshake: %v", err)
			return
		}
		defer recoverConnection(conn)
		panic("while serving")
	}()
	c := dialCloseClient(t, ln.Addr().String(), certPath)
	ended, _ := c.answered(t)
	<-done
	if ended {
		t.Error("server ended the TLS session after a panic")
	}
}
