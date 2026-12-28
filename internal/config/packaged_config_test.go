// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const packagedConfigPath = "../../packaging/config/sudosrv.yaml"

// requireLoopbackIP fails unless addr is host:port with a literal loopback IP.
// It is deliberately stricter than isLoopbackListenAddress: what a shipped file
// binds must not depend on how a name resolves on the installing host.
func requireLoopbackIP(t *testing.T, key, addr string) {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s = %q is not host:port: %v", key, addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		t.Errorf("%s = %q, want a literal loopback address: the plaintext protocol has no authentication", key, addr)
	}
}

// What the deb, rpm and Arch packages install, and what a new operator copies
// from examples/, must not offer the unauthenticated listener to the network.
func TestShippedConfigsKeepPlaintextOnLoopback(t *testing.T) {
	t.Parallel()
	for _, path := range []string{packagedConfigPath, "../../examples/config.yaml"} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			t.Parallel()
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig(%s): %v", path, err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate(%s): %v", path, err)
			}
			requireLoopbackIP(t, "server.listen_address", cfg.Server.ListenAddress)
		})
	}
}

// The commented TLS block in the packaged file is what an operator enables to
// accept logs from the network, so uncommenting it has to give a configuration
// that loads, validates and checks client certificates -- with nothing else to
// add and the plaintext listener still on loopback.
func TestPackagedTLSExampleIsComplete(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(packagedConfigPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	keys := []string{"listen_address_tls", "tls_cert_file", "tls_key_file", "tls_check_peer", "tls_cacert_file"}
	lines := strings.Split(string(data), "\n")
	for _, key := range keys {
		prefix := "  # " + key + ":"
		found := 0
		for i, line := range lines {
			if strings.HasPrefix(line, prefix) {
				lines[i] = "  " + strings.TrimPrefix(line, "  # ")
				found++
			}
		}
		if found != 1 {
			t.Fatalf("packaged config has %d commented %q lines, want exactly 1", found, key)
		}
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig with the TLS example enabled: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate with the TLS example enabled: %v", err)
	}
	if !cfg.Server.TLSCheckPeer {
		t.Error("the TLS example does not enable tls_check_peer")
	}
	for key, value := range map[string]string{
		"listen_address_tls": cfg.Server.ListenAddressTLS,
		"tls_cert_file":      cfg.Server.TLSCertFile,
		"tls_key_file":       cfg.Server.TLSKeyFile,
		"tls_cacert_file":    cfg.Server.TLSCACertFile,
	} {
		if value == "" {
			t.Errorf("the TLS example leaves %s empty", key)
		}
	}
	requireLoopbackIP(t, "server.listen_address", cfg.Server.ListenAddress)
}
