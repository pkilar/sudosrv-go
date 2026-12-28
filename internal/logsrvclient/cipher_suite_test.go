// SPDX-License-Identifier: Apache-2.0
package logsrvclient

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A server that speaks TLS 1.2 gets the forward-secret AEAD suites and no
// other: crypto/tls would offer CBC suites by default.
func TestConnectOffersOnlyAEADSuitesForTLS12(t *testing.T) {
	ca := newTestCA(t, "ca")
	cert := ca.server(t, loopback, nil)
	suites := map[uint16]bool{ // true: accepted
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       true,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       true,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: true,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:          false,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:          false,
	}
	for suite, accepted := range suites {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			addr := serveTLSOnce(t, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{suite},
			})
			cfg := tlsClientConfig(addr, ca.bundle(t))
			cfg.TLSMinVersion = "1.2"
			if accepted {
				mustConnect(t, cfg)
				return
			}
			if err := mustRefuse(t, cfg); !strings.Contains(err.Error(), "handshake failure") {
				t.Errorf("Connect = %v, want a handshake failure", err)
			}
		})
	}
}

// startReleasedTLS runs the installed sudo_logsrvd with a TLS listener on a
// loopback port, and returns its address and the CA bundle that signed it.
func startReleasedTLS(t *testing.T) (addr, caFile string) {
	t.Helper()
	const binary = "/usr/bin/sudo_logsrvd"
	if _, err := os.Stat(binary); err != nil {
		t.Skipf("%s is not installed: %v", binary, err)
	}
	ca := newTestCA(t, "ca")
	cert := ca.server(t, loopback, nil)
	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("server key is a %T", cert.PrivateKey)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certFile := writeFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyFile := writeFile(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	caFile = ca.bundle(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr = ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "logsrvd.conf")
	text := fmt.Sprintf("[server]\nlisten_address = %s(tls)\ntls_cert = %s\ntls_key = %s\ntls_cacert = %s\n"+
		"pid_file = %s/pid\nserver_log = stderr\n[iolog]\niolog_dir = %s/io\n[eventlog]\nlog_type = none\n",
		addr, certFile, keyFile, caFile, dir, dir)
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var output bytes.Buffer
	cmd := exec.Command(binary, "-n", "-f", conf)
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", binary, err)
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			t.Cleanup(stop)
			return addr, caFile
		}
		time.Sleep(10 * time.Millisecond) // the server is starting
	}
	stop()
	t.Fatalf("%s did not start listening: %s", binary, output.String())
	return "", ""
}

// A released C server, as built against OpenSSL, offers a suite of the list.
func TestReleasedSudoLogsrvdOffersAnAcceptedTLS12Suite(t *testing.T) {
	addr, caFile := startReleasedTLS(t)
	cfg := tlsClientConfig(addr, caFile)
	cfg.TLSMinVersion = "1.2"
	mustConnect(t, cfg)

	// The server also speaks 1.3, so hold the client to 1.2 to see the suite.
	tlsConfig, err := buildTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	tlsConfig.MaxVersion = tls.VersionTLS12
	dialer := &tls.Dialer{Config: tlsConfig}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("TLS 1.2 handshake with sudo_logsrvd: %v", err)
	}
	defer func() { _ = conn.Close() }()
	secured, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("dialled a %T", conn)
	}
	state := secured.ConnectionState()
	name := tls.CipherSuiteName(state.CipherSuite)
	if state.Version != tls.VersionTLS12 || !strings.Contains(name, "GCM") && !strings.Contains(name, "CHACHA20") {
		t.Errorf("negotiated %s with %s, want an AEAD suite of TLS 1.2", tls.VersionName(state.Version), name)
	}
}
