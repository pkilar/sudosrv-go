// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/api_tls_reload_test.go
package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type apiTLSFiles struct {
	certPath, keyPath, body string
}

func newAPITLSFiles(t *testing.T) apiTLSFiles {
	t.Helper()
	dir := t.TempDir()
	f := apiTLSFiles{certPath: filepath.Join(dir, "api.pem"), keyPath: filepath.Join(dir, "api.key")}
	writeKeyPairAt(t, f.certPath, f.keyPath, 1)
	f.body = fmt.Sprintf("server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n"+
		"local_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n"+
		"api:\n  listen_address: \"127.0.0.1:0\"\n  auth_token: %q\n  tls_cert_file: %q\n  tls_key_file: %q\n",
		filepath.Join(dir, "logs"), testToken, f.certPath, f.keyPath)
	return f
}

// servedAPISerial returns the serial number of the certificate the management
// API presents to a new connection.
func servedAPISerial(t *testing.T, srv *Server, certs ...string) int64 {
	t.Helper()
	roots := x509.NewCertPool()
	for _, path := range certs {
		if !roots.AppendCertsFromPEM(readFile(t, path)) {
			t.Fatalf("%s is not usable PEM", path)
		}
	}
	conn, err := dialTLSConn(t, srv.apiServer.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("dial the API: %v", err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().Version; got != tls.VersionTLS13 {
		t.Errorf("API negotiated TLS version %#x, want 1.3", got)
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

// SIGHUP reads the API's certificate again, even when the file looks unchanged
// to the check made on each handshake.
func TestReload_APICertificateIsReadAgain(t *testing.T) {
	f := newAPITLSFiles(t)
	const size = 2048
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	install := func(certPEM, keyPEM []byte) {
		t.Helper()
		for path, data := range map[string][]byte{f.certPath: certPEM, f.keyPath: keyPEM} {
			writeFile(t, path, padded(t, data, size))
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatalf("Chtimes %s: %v", path, err)
			}
		}
	}
	install(readFile(t, f.certPath), readFile(t, f.keyPath))
	srv, _, _ := startFromBody(t, f.body)
	old := filepath.Join(t.TempDir(), "old.pem")
	writeFile(t, old, readFile(t, f.certPath))

	next := t.TempDir()
	nextCert, nextKey := filepath.Join(next, "api.pem"), filepath.Join(next, "api.key")
	writeKeyPairAt(t, nextCert, nextKey, 2)
	install(readFile(t, nextCert), readFile(t, nextKey))

	if got := servedAPISerial(t, srv, old, nextCert); got != 1 {
		t.Fatalf("serial before the reload = %d, want 1 (the replacement was made to look unchanged)", got)
	}
	srv.reload()
	if got := servedAPISerial(t, srv, old, nextCert); got != 2 {
		t.Errorf("serial after the reload = %d, want 2", got)
	}
}

// A certificate renewed in place is served without a signal, and a reload that
// cannot load the API's pair is rejected as a whole, keeping the one in force.
func TestReload_APICertificateRenewalAndRejection(t *testing.T) {
	f := newAPITLSFiles(t)
	srv, _, _ := startFromBody(t, f.body)

	writeKeyPairAt(t, f.certPath, f.keyPath, 7)
	renewed := filepath.Join(t.TempDir(), "renewed.pem")
	writeFile(t, renewed, readFile(t, f.certPath))
	if got := servedAPISerial(t, srv, renewed); got != 7 {
		t.Fatalf("serial after a renewal in place = %d, want 7", got)
	}

	before := srv.config.Load()
	writeFile(t, f.certPath, []byte("not a certificate"))
	srv.reload()
	if srv.config.Load() != before {
		t.Error("a reload with an unusable API certificate was accepted")
	}
	if got := servedAPISerial(t, srv, renewed); got != 7 {
		t.Errorf("serial after the rejected reload = %d, want 7", got)
	}
}
