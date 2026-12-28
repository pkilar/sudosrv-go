// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/close_test.go

package connection

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"uuid"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"
)

// streamEnd remembers reaching the end of a TCP stream, which is what the
// server puts beneath TLS and what a client needs to see a severed connection.
type streamEnd struct {
	net.Conn
	ended atomic.Bool
}

func (c *streamEnd) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.ended.Store(true)
	}
	return n, err
}

func (c *streamEnd) StreamEnded() bool { return c.ended.Load() }

// A client that ends the TLS session of an unfinished exchange is answered in
// kind, but only if what it sent is stored: a session that cannot be closed may
// hold some of it in memory.
func TestCloseAnswersOnlyForAStoredSession(t *testing.T) {
	web := httptest.NewTLSServer(nil)
	certs := web.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	web.Close()

	for name, c := range map[string]struct {
		closeErr error
		// plain leaves out the record of the stream's end.
		plain    bool
		answered bool
	}{
		"session closed":                     {answered: true},
		"session not closed":                 {closeErr: syscall.EIO},
		"nothing tells how the stream ended": {plain: true},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()
			done := make(chan struct{})
			go func() {
				defer close(done)
				tcp, err := ln.Accept()
				if err != nil {
					t.Errorf("accept: %v", err)
					return
				}
				var beneath net.Conn = &streamEnd{Conn: tcp}
				if c.plain {
					beneath = tcp
				}
				h := NewHandler(tls.Server(beneath, &tls.Config{Certificates: certs}),
					&config.Config{Server: config.ServerConfig{Mode: "local"}})
				h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
					return &mockSessionHandler{t: t,
						HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) { return nil, nil },
						CloseFn:        func() error { return c.closeErr },
					}, nil
				}
				h.Handle()
			}()

			tcp, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = tcp.Close() }()
			raw := &streamEnd{Conn: tcp}
			conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
			if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			accept := eventTestAccept("/bin/ls")
			accept.ExpectIobufs = true
			if err := logsrvclient.WriteMessage(conn, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}}); err != nil {
				t.Fatalf("send accept: %v", err)
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatalf("end the TLS session: %v", err)
			}
			if _, err := io.Copy(io.Discard, conn); err != nil && c.answered {
				t.Fatalf("read: %v", err)
			}
			<-done
			if got := !raw.ended.Load(); got != c.answered {
				t.Errorf("server ended the TLS session = %v, want %v", got, c.answered)
			}
		})
	}
}
