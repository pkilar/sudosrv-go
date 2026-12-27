// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/metrics"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
	"time"
)

// tlsOnlyConfigFile writes a TLS-only config the way an operator would, so that
// every key not named in serverExtra takes its real shipped default.
func tlsOnlyConfigFile(t *testing.T, configPath, certPath, keyPath, serverExtra string) {
	t.Helper()
	body := fmt.Sprintf("server:\n  mode: \"local\"\n  listen_address: \"\"\n  listen_address_tls: \"127.0.0.1:0\"\n"+
		"  tls_cert_file: %q\n  tls_key_file: %q\n%s"+
		"local_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n",
		certPath, keyPath, serverExtra, filepath.Join(filepath.Dir(configPath), "logs"))
	if err := os.WriteFile(configPath, []byte(body), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

// startFromConfigFile loads configPath and starts a server that reload() can
// later re-read it from.
func startFromConfigFile(t *testing.T, configPath string) (*Server, string) {
	t.Helper()
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	srv, err := NewServer(cfg, configPath, new(slog.LevelVar))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { shutdown(srv) })
	return srv, srv.listeners[0].ln.Addr().String()
}

func dialTLSConn(t *testing.T, addr string, tc *tls.Config) (*tls.Conn, error) {
	t.Helper()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tc}
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("dialer returned %T, want *tls.Conn", conn)
	}
	return tlsConn, nil
}

// Pins the TLS 1.3 floor at the handshake, not just in the version mapping.
// Without it a network attacker can keep sessions on TLS 1.2 and its weaker
// suites although the operator never asked for 1.2.
func TestTLSListener_DefaultMinVersionRefusesTLS12(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	start := func(t *testing.T, serverExtra string) string {
		configPath := filepath.Join(t.TempDir(), "config.yaml")
		tlsOnlyConfigFile(t, configPath, certPath, keyPath, serverExtra)
		_, addr := startFromConfigFile(t, configPath)
		return addr
	}
	client := func(minVer, maxVer uint16) *tls.Config {
		return &tls.Config{
			RootCAs:    serverRoots(t, certPath),
			ServerName: "localhost",
			MinVersion: minVer,
			MaxVersion: maxVer,
		}
	}

	t.Run("DefaultRefusesTLS12", func(t *testing.T) {
		addr := start(t, "")
		conn, err := dialTLSConn(t, addr, client(tls.VersionTLS12, tls.VersionTLS12))
		if err == nil {
			_ = conn.Close()
			t.Fatal("a client capped at TLS 1.2 completed the handshake with the default tls_min_version")
		}
		if !strings.Contains(err.Error(), "protocol version not supported") {
			t.Errorf("handshake failed for another reason: %v", err)
		}
	})

	t.Run("DefaultAcceptsTLS13", func(t *testing.T) {
		addr := start(t, "")
		conn, err := dialTLSConn(t, addr, client(tls.VersionTLS13, tls.VersionTLS13))
		if err != nil {
			t.Fatalf("TLS 1.3 client refused: %v", err)
		}
		defer conn.Close()
		if got := conn.ConnectionState().Version; got != tls.VersionTLS13 {
			t.Errorf("negotiated version %#x, want TLS 1.3", got)
		}
	})

	// The control: the refusal above is the floor, not a broken TLS 1.2 client.
	t.Run("ExplicitTLS12IsHonoured", func(t *testing.T) {
		addr := start(t, "  tls_min_version: \"1.2\"\n")
		conn, err := dialTLSConn(t, addr, client(tls.VersionTLS12, tls.VersionTLS12))
		if err != nil {
			t.Fatalf("TLS 1.2 client refused although tls_min_version is 1.2: %v", err)
		}
		_ = conn.Close()
	})
}

// unusableCABundles returns CA bundle paths that each must be fatal.
func unusableCABundles(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	return map[string]string{
		"Missing":   filepath.Join(dir, "absent.pem"),
		"Empty":     write("empty.pem", ""),
		"NotPEM":    write("junk.pem", "not a certificate\n"),
		"Directory": t.TempDir(),
	}
}

// Pins that the listener refuses to start when tls_cacert_file cannot be used.
// A fallback would silently trust the whole system store, or nobody's
// certificate at all, where the operator named one private CA.
func TestStart_UnusableCABundleIsFatal(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	for name, caPath := range unusableCABundles(t) {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t, &config.Config{
				Server: config.ServerConfig{
					Mode:             "local",
					ListenAddressTLS: "127.0.0.1:0",
					TLSCertFile:      certPath,
					TLSKeyFile:       keyPath,
					TLSCACertFile:    caPath,
					TLSCheckPeer:     true,
				},
			})
			err := srv.Start()
			if err == nil {
				shutdown(srv)
				t.Fatalf("Start succeeded with an unusable CA bundle %s", caPath)
			}
			if !strings.Contains(err.Error(), "server.tls_cacert_file") {
				t.Errorf("Start failed for another reason: %v", err)
			}
			if len(srv.listeners) != 0 {
				t.Errorf("%d listener(s) left open after the failed start", len(srv.listeners))
			}
		})
	}
}

// serverAnswersHello sends a ClientHello and waits for the reply. A reply is
// proof of admission: under TLS 1.3 a successful handshake alone is not.
func serverAnswersHello(t *testing.T, addr string, tc *tls.Config) error {
	t.Helper()
	conn, err := dialTLSConn(t, addr, tc)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	hello := &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "test"}}}
	if err := logsrvclient.WriteMessage(conn, hello); err != nil {
		return err
	}
	var length [4]byte
	_, err = io.ReadFull(conn, length[:])
	return err
}

// Pins that a reload naming an unusable CA bundle keeps the previous client
// verification. Otherwise a typo at SIGHUP time widens or removes mTLS.
func TestReload_UnusableCABundleKeepsClientVerification(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := generateSelfSignedCert(t)
	ca := newCA(t, dir)
	configPath := filepath.Join(dir, "config.yaml")
	extra := func(caPath string) string {
		return fmt.Sprintf("  tls_check_peer: true\n  tls_cacert_file: %q\n", caPath)
	}
	tlsOnlyConfigFile(t, configPath, certPath, keyPath, extra(ca.caPEMPath))
	srv, addr := startFromConfigFile(t, configPath)

	tlsOnlyConfigFile(t, configPath, certPath, keyPath, extra(unusableCABundles(t)["Empty"]))
	srv.reload()

	if got := srv.config.Load().Server.TLSCACertFile; got != ca.caPEMPath {
		t.Errorf("stored tls_cacert_file = %q, want the previous %q", got, ca.caPEMPath)
	}
	err := dialTLS(t, addr, certPath, nil)
	if err == nil || !strings.Contains(err.Error(), "certificate required") {
		t.Errorf("certificate-less client after the rejected reload: err = %v, want \"certificate required\"", err)
	}
	trusted := &tls.Config{
		RootCAs:      serverRoots(t, certPath),
		ServerName:   "localhost",
		Certificates: []tls.Certificate{ca.issueClient(t, dir, "relay01")},
	}
	if err := serverAnswersHello(t, addr, trusted); err != nil {
		t.Errorf("client from the previously configured CA refused after the rejected reload: %v", err)
	}
}

// ticketCache reports when the client has stored a session ticket.
type ticketCache struct {
	tls.ClientSessionCache
	stored chan struct{}
}

func (c *ticketCache) Put(key string, cs *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, cs)
	if cs != nil {
		select {
		case c.stored <- struct{}{}:
		default:
		}
	}
}

// Pins that enabling tls_check_peer by reload also covers TLS session
// resumption. Without it a client holding a ticket from before the reload would
// keep connecting with no certificate until the ticket expired.
func TestReload_EnableCheckPeerRejectsResumedSession(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := generateSelfSignedCert(t)
	ca := newCA(t, dir)
	configPath := filepath.Join(dir, "config.yaml")
	extra := func(checkPeer bool) string {
		return fmt.Sprintf("  tls_check_peer: %t\n  tls_cacert_file: %q\n", checkPeer, ca.caPEMPath)
	}
	tlsOnlyConfigFile(t, configPath, certPath, keyPath, extra(false))
	srv, addr := startFromConfigFile(t, configPath)

	cache := &ticketCache{ClientSessionCache: tls.NewLRUClientSessionCache(4), stored: make(chan struct{}, 1)}
	clientCfg := &tls.Config{
		RootCAs:            serverRoots(t, certPath),
		ServerName:         "localhost",
		ClientSessionCache: cache,
	}

	first, err := dialTLSConn(t, addr, clientCfg)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	// A TLS 1.3 ticket arrives after the handshake and is only processed by a
	// Read, which then blocks until the connection is closed.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		var buf [1]byte
		_, _ = first.Read(buf[:])
	}()
	select {
	case <-cache.stored:
	case <-time.After(5 * time.Second):
		_ = first.Close()
		t.Fatal("the server issued no session ticket, so this test cannot exercise resumption")
	}
	_ = first.Close()
	<-readDone

	// The control: the ticket really does resume while nothing has changed.
	second, err := dialTLSConn(t, addr, clientCfg)
	if err != nil {
		t.Fatalf("second connection: %v", err)
	}
	resumed := second.ConnectionState().DidResume
	_ = second.Close()
	if !resumed {
		t.Fatal("second connection did not resume; the reload check below would prove nothing")
	}

	tlsOnlyConfigFile(t, configPath, certPath, keyPath, extra(true))
	srv.reload()

	third, err := dialTLSConn(t, addr, clientCfg)
	if err == nil {
		// TLS 1.3 reports the server's refusal on the first read.
		defer third.Close()
		if err := third.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		var buf [1]byte
		_, err = third.Read(buf[:])
	}
	if err == nil || !strings.Contains(err.Error(), "certificate required") {
		t.Fatalf("client resuming a pre-reload ticket with no certificate: err = %v, want \"certificate required\"", err)
	}
}

// Pins that every form of broken renewal keeps the last good key pair. Without
// it one bad file write takes the TLS listener down, and sudo then refuses to
// run commands on every client.
func TestKeyPairReloader_InvalidRenewalKeepsLastGood(t *testing.T) {
	tests := []struct {
		name  string
		spoil func(t *testing.T, certPath, keyPath string)
	}{
		{"KeyDoesNotMatchCertificate", func(t *testing.T, certPath, _ string) {
			other := filepath.Join(t.TempDir(), "other.key")
			writeKeyPairAt(t, certPath, other, 2)
		}},
		{"CertificateRemoved", func(t *testing.T, certPath, _ string) {
			if err := os.Remove(certPath); err != nil {
				t.Fatalf("remove: %v", err)
			}
		}},
		{"KeyRemoved", func(t *testing.T, _, keyPath string) {
			if err := os.Remove(keyPath); err != nil {
				t.Fatalf("remove: %v", err)
			}
		}},
		{"KeyEmptied", func(t *testing.T, _, keyPath string) {
			if err := os.WriteFile(keyPath, nil, 0600); err != nil {
				t.Fatalf("truncate: %v", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			writeKeyPairAt(t, certPath, keyPath, 1)
			r, err := newKeyPairReloader(certPath, keyPath)
			if err != nil {
				t.Fatalf("newKeyPairReloader: %v", err)
			}
			good, err := r.GetCertificate(nil)
			if err != nil {
				t.Fatalf("GetCertificate: %v", err)
			}

			tt.spoil(t, certPath, keyPath)

			for attempt := range 2 {
				got, err := r.GetCertificate(nil)
				if err != nil || got != good {
					t.Fatalf("handshake %d after the bad renewal: cert kept = %t, err = %v; want the last good pair",
						attempt, got == good, err)
				}
			}
		})
	}
}

// expectClosedByServer asserts the server hung up on conn rather than leaving
// it open, which a silent admitted connection would be.
func expectClosedByServer(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var buf [1]byte
	_, err := conn.Read(buf[:])
	if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("over-cap connection: read err = %v, want it closed by the server", err)
	}
}

// Pins the max_connections accounting over many accept/reject/close cycles. A
// leaked slot lets an attacker wedge the server for good; an extra release
// lets them exceed the cap.
func TestAcceptLoop_CapSlotsStayBalanced(t *testing.T) {
	// Reads the global metrics; not parallel.
	metrics.Global.Reset()
	t.Cleanup(metrics.Global.Reset)

	const limit, cycles, overCap = 2, 20, 2
	srv := newTestServer(t, &config.Config{
		Server: config.ServerConfig{
			Mode:           "local",
			ListenAddress:  "127.0.0.1:0",
			MaxConnections: limit,
			IdleTimeout:    30 * time.Second,
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Registered before the clients' cleanups so that it runs after them: a
	// handler blocked in read only exits once its peer hangs up.
	t.Cleanup(func() { shutdown(srv) })
	addr := srv.listeners[0].ln.Addr().String()

	dial := func() net.Conn {
		d := net.Dialer{Timeout: 2 * time.Second}
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	for cycle := range cycles {
		held := []net.Conn{dial(), dial()}
		for range overCap {
			expectClosedByServer(t, dial())
		}
		// One goroutine accepts in arrival order, so by the time the over-cap
		// peers were turned away both held connections own a slot.
		if got := len(srv.connSem); got != limit {
			t.Fatalf("cycle %d: %d slots in use with %d clients connected", cycle, got, limit)
		}
		for _, c := range held {
			_ = c.Close()
		}
		deadline := time.Now().Add(2 * time.Second)
		for len(srv.connSem) != 0 || metrics.Global.GetActiveConnections() != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("cycle %d: slots not released: in use %d, active %d",
					cycle, len(srv.connSem), metrics.Global.GetActiveConnections())
			}
			runtimeYield()
		}
	}

	if got, want := metrics.Global.GetTotalConnections(), int64(limit*cycles); got != want {
		t.Errorf("accepted connections = %d, want %d", got, want)
	}
	if got, want := metrics.Global.GetFailedConnections(), int64(overCap*cycles); got != want {
		t.Errorf("rejected connections = %d, want %d", got, want)
	}
}
