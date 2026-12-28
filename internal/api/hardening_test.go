// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/sessions"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return b
}

// Each kind of failed authentication is recorded with the peer's address and
// without anything the peer sent as a credential.
func TestAuthFailuresAreLogged(t *testing.T) {
	const nearMiss = "test-token-0123456789-012345678X"
	for name, header := range map[string]string{
		"no header":    "",
		"other scheme": "Basic dXNlcjpwYXNz",
		"wrong token":  "Bearer " + nearMiss,
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newTestServer(t, testToken)
			log := captureLog(t)
			rec := serve(t, srv, http.MethodGet, "/api/v1/sessions", header)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if rec.Header().Get("Connection") != "close" {
				t.Error("an unauthenticated peer was allowed to keep its connection")
			}
			got := log.String()
			for _, want := range []string{"level=WARN", "authentication failed", "remote_addr="} {
				if !strings.Contains(got, want) {
					t.Errorf("log lacks %q: %s", want, got)
				}
			}
			if header != "" && (strings.Contains(got, nearMiss) || strings.Contains(got, "dXNlcjpwYXNz")) {
				t.Errorf("the credential was logged: %s", got)
			}
		})
	}
}

func TestAuthFailureFloodIsBounded(t *testing.T) {
	srv, _ := newTestServer(t, testToken)
	log := captureLog(t)
	for _, route := range []string{"/api/v1/sessions", "/api/v1/sessions/x", "/api/v1/relay"} {
		for range 500 {
			serve(t, srv, http.MethodGet, route, "Bearer wrong")
		}
	}
	if got := strings.Count(log.String(), "authentication failed"); got > 20 || got == 0 {
		t.Errorf("1500 failures wrote %d records, want at least one and at most 20", got)
	}

	log = captureLog(t)
	serve(t, srv, http.MethodGet, "/api/v1/sessions", "Bearer "+testToken)
	if log.String() != "" {
		t.Errorf("a successful request was logged as a failure: %s", log.String())
	}
}

// listenAndServe runs a real API server and returns its address.
func listenAndServe(t *testing.T, cfg config.APIConfig, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) string {
	t.Helper()
	srv, err := NewServer(cfg, sessions.NewRegistry())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if getCertificate != nil {
		srv.SetCertificateSource(getCertificate)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// Connections the test left open are cut off when the context ends.
		_ = srv.Shutdown(ctx)
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return srv.Addr().String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	return conn
}

// request asks for the session list on conn and returns the status, or an
// error when the server has closed the connection.
func request(conn net.Conn) (int, error) {
	_, err := io.WriteString(conn, "GET /api/v1/sessions HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer "+testToken+"\r\n\r\n")
	if err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

// The API serves a bounded number of authenticated connections at once. One more
// is told so and closed, and a connection that ends makes room again.
func TestConnectionCap(t *testing.T) {
	captureLog(t)
	addr := listenAndServe(t, config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken}, nil)

	held := make([]net.Conn, maxAuthenticated)
	for i := range held {
		held[i] = dial(t, addr)
		if status, err := request(held[i]); err != nil || status != http.StatusOK {
			t.Fatalf("connection %d of %d: status %d, %v", i+1, maxAuthenticated, status, err)
		}
	}
	over := dial(t, addr)
	if status, err := request(over); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("connection %d: status %d, %v; want 503", maxAuthenticated+1, status, err)
	}
	if _, err := over.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection %d was left open: %v", maxAuthenticated+1, err)
	}

	if err := held[0].Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// The server notices the close in its own time.
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := request(dial(t, addr))
		if err == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no room after a connection was closed: status %d, %v", status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// selfSigned makes a certificate for localhost with the given serial number.
func selfSigned(t *testing.T, serial int64) (*tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

// With a certificate source each handshake asks it, TLS 1.3 stays the floor,
// and the cap counts TLS connections too.
func TestCertificateSource(t *testing.T) {
	captureLog(t)
	first, firstParsed := selfSigned(t, 1)
	second, secondParsed := selfSigned(t, 2)
	var mu sync.Mutex
	current := first
	// The files are never read: the source replaces them.
	addr := listenAndServe(t, config.APIConfig{
		ListenAddress: "127.0.0.1:0", AuthToken: testToken,
		TLSCertFile: "/nonexistent/api.crt", TLSKeyFile: "/nonexistent/api.key",
	}, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	})

	roots := x509.NewCertPool()
	roots.AddCert(firstParsed)
	roots.AddCert(secondParsed)
	handshake := func(maxVersion uint16) (int64, error) {
		conn := tls.Client(dial(t, addr), &tls.Config{RootCAs: roots, ServerName: "localhost", MaxVersion: maxVersion})
		if err := conn.HandshakeContext(t.Context()); err != nil {
			return 0, err
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(), nil
	}
	if serial, err := handshake(0); err != nil || serial != 1 {
		t.Errorf("first handshake: serial %d, %v; want 1", serial, err)
	}
	mu.Lock()
	current = second
	mu.Unlock()
	if serial, err := handshake(0); err != nil || serial != 2 {
		t.Errorf("handshake after the source changed: serial %d, %v; want 2", serial, err)
	}
	if serial, err := handshake(tls.VersionTLS12); err == nil {
		t.Errorf("a TLS 1.2 handshake succeeded with serial %d", serial)
	}

	for i := range maxAuthenticated {
		conn := tls.Client(dial(t, addr), &tls.Config{RootCAs: roots, ServerName: "localhost"})
		if status, err := request(conn); err != nil || status != http.StatusOK {
			t.Fatalf("TLS connection %d of %d: status %d, %v", i+1, maxAuthenticated, status, err)
		}
	}
	over := tls.Client(dial(t, addr), &tls.Config{RootCAs: roots, ServerName: "localhost"})
	if status, err := request(over); err != nil || status != http.StatusServiceUnavailable {
		t.Errorf("a TLS connection beyond the cap: status %d, %v; want 503", status, err)
	}
}
