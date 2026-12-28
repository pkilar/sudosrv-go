// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/tls_trust_test.go
package server

import (
	"crypto/tls"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// A reload that drops the CA bundle while keeping tls_check_peer must not fall
// back to the system trust store.
func TestReload_DroppingCABundleKeepsClientVerification(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := generateSelfSignedCert(t)
	ca := newCA(t, dir)
	configPath := filepath.Join(dir, "config.yaml")
	tlsOnlyConfigFile(t, configPath, certPath, keyPath,
		fmt.Sprintf("  tls_check_peer: true\n  tls_cacert_file: %q\n", ca.caPEMPath))
	srv, addr := startFromConfigFile(t, configPath)

	capture := captureAllLogs(t)
	tlsOnlyConfigFile(t, configPath, certPath, keyPath, "  tls_check_peer: true\n")
	srv.reload()

	if !strings.Contains(capture.String(), "tls_check_peer_system_roots") {
		t.Errorf("the rejected reload did not say what to set; log:\n%s", capture.String())
	}
	if got := srv.config.Load().Server.TLSCACertFile; got != ca.caPEMPath {
		t.Errorf("stored tls_cacert_file = %q, want the previous %q", got, ca.caPEMPath)
	}
	trusted := &tls.Config{
		RootCAs:      serverRoots(t, certPath),
		ServerName:   "localhost",
		Certificates: []tls.Certificate{ca.issueClient(t, dir, "relay01")},
	}
	if err := serverAnswersHello(t, addr, trusted); err != nil {
		t.Errorf("client from the configured CA refused after the rejected reload: %v", err)
	}
}

// With TLS 1.2 allowed, a peer that offers only CBC suites is refused and one
// that offers an AEAD suite is served, whether or not the list is configured.
func TestTLS12CipherSuites(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	for name, extra := range map[string]string{
		"unset":      "",
		"configured": "  tls_ciphers_v12: [TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]\n",
	} {
		t.Run(name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yaml")
			tlsOnlyConfigFile(t, configPath, certPath, keyPath, "  tls_min_version: \"1.2\"\n"+extra)
			_, addr := startFromConfigFile(t, configPath)

			client := func(suites ...uint16) *tls.Config {
				return &tls.Config{
					RootCAs:      serverRoots(t, certPath),
					ServerName:   "localhost",
					MinVersion:   tls.VersionTLS12,
					MaxVersion:   tls.VersionTLS12,
					CipherSuites: suites,
				}
			}
			err := serverAnswersHello(t, addr, client(
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA))
			if err == nil || !strings.Contains(err.Error(), "handshake failure") {
				t.Errorf("CBC-only client: err = %v, want a handshake failure", err)
			}
			err = serverAnswersHello(t, addr, client(
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
			if err != nil {
				t.Errorf("AEAD client refused: %v", err)
			}
		})
	}
}
