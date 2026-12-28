// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const builtinPlaintext = "127.0.0.1:30343"

// loadServerYAML loads body the way the daemon does.
func loadServerYAML(t *testing.T, body string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig(%q): %v", body, err)
	}
	return cfg
}

const tlsKeys = "  tls_cert_file: /etc/sudosrv/server.crt\n  tls_key_file: /etc/sudosrv/server.key\n"

// The built-in plaintext listener exists for a file that names no listener at
// all. A file that made any choice of its own gets exactly what it asked for.
func TestPlaintextDefaultOnlyWhenNoListenerIsSet(t *testing.T) {
	t.Parallel()
	const tlsAddr = "0.0.0.0:30344"
	const tlsLine = "  listen_address_tls: \"" + tlsAddr + "\"\n"
	tests := []struct {
		name      string
		body      string
		wantPlain string
		wantTLS   string
	}{
		{"EmptyFile", "", builtinPlaintext, ""},
		{"CommentsOnly", "# nothing here\n", builtinPlaintext, ""},
		{"NoServerSection", "local_storage:\n  compress: true\n", builtinPlaintext, ""},
		{"NullServerSection", "server:\n", builtinPlaintext, ""},
		{"EmptyServerMapping", "server: {}\n", builtinPlaintext, ""},
		{"ServerWithoutListeners", "server:\n  mode: local\n", builtinPlaintext, ""},
		{"APIListenAddressDoesNotCount", "api:\n  listen_address: 127.0.0.1:30345\n", builtinPlaintext, ""},
		{"TLSOnly", "server:\n" + tlsLine + tlsKeys, "", tlsAddr},
		{"TLSOnlyFlowStyle", "server: {listen_address_tls: \"" + tlsAddr + "\"}\n", "", tlsAddr},
		{"TLSOnlyThroughMergeKey", "server:\n  <<: {listen_address_tls: \"" + tlsAddr + "\"}\n", "", tlsAddr},
		{"TLSOnlyFirstOfTwoDocuments", "server:\n" + tlsLine + "---\nserver:\n  listen_address: 127.0.0.1:1\n", "", tlsAddr},
		{"EmptyPlaintextWithTLS", "server:\n  listen_address: \"\"\n" + tlsLine, "", tlsAddr},
		{"NullPlaintextWithTLS", "server:\n  listen_address:\n" + tlsLine, "", tlsAddr},
		{"TildePlaintextWithTLS", "server:\n  listen_address: ~\n" + tlsLine, "", tlsAddr},
		{"PlaintextOnly", "server:\n  listen_address: 127.0.0.1:9000\n", "127.0.0.1:9000", ""},
		{"PlaintextThroughMergeKey", "server:\n  <<: {listen_address: \"127.0.0.1:9000\"}\n" + tlsLine, "127.0.0.1:9000", tlsAddr},
		{"Both", "server:\n  listen_address: 127.0.0.1:9000\n" + tlsLine, "127.0.0.1:9000", tlsAddr},
		{"BothWithDefaultSpelledOut", "server:\n  listen_address: " + builtinPlaintext + "\n" + tlsLine, builtinPlaintext, tlsAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := loadServerYAML(t, tt.body)
			if got := cfg.Server.ListenAddress; got != tt.wantPlain {
				t.Errorf("listen_address = %q, want %q", got, tt.wantPlain)
			}
			if got := cfg.Server.ListenAddressTLS; got != tt.wantTLS {
				t.Errorf("listen_address_tls = %q, want %q", got, tt.wantTLS)
			}
		})
	}
}

// Setting a listener key to nothing is a choice too: it must not be answered
// with a listener the operator did not name.
func TestEmptyListenerKeyDoesNotFallBackToDefault(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"EmptyPlaintext": "server:\n  listen_address: \"\"\n",
		"NullPlaintext":  "server:\n  listen_address:\n",
		"EmptyTLS":       "server:\n  listen_address_tls: \"\"\n",
		"NullTLS":        "server:\n  listen_address_tls:\n",
		"BothEmpty":      "server:\n  listen_address: \"\"\n  listen_address_tls: \"\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := loadServerYAML(t, body)
			if cfg.Server.ListenAddress != "" {
				t.Errorf("listen_address = %q, want none", cfg.Server.ListenAddress)
			}
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "at least one listen address") {
				t.Errorf("Validate() = %v, want \"at least one listen address\"", err)
			}
		})
	}
}

// mutualTLSConfig is a tls_check_peer configuration with the given plaintext
// listener; "" leaves listen_address out of the file.
func mutualTLSConfig(t *testing.T, plaintext string) *Config {
	t.Helper()
	body := "server:\n  listen_address_tls: \"0.0.0.0:30344\"\n  tls_check_peer: true\n" +
		"  tls_cacert_file: /etc/sudosrv/ca.pem\n" + tlsKeys
	if plaintext != "" {
		body += "  listen_address: \"" + plaintext + "\"\n"
	}
	return loadServerYAML(t, body)
}

// A plaintext port reachable from the network lets any client skip the
// certificate check, so the combination is refused.
func TestCheckPeerRefusesExposedPlaintextListener(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{
		"0.0.0.0:30343",
		"[::]:30343",
		":30343",
		"*:30343",
		"10.1.2.3:30343",
		"192.0.2.7:30343",
		"[2001:db8::1]:30343",
		"[::ffff:10.1.2.3]:30343",
		"logs.example.com:30343",
		"localhost.example.com:30343",
		"127.0.0.1.example.com:30343",
		"127.0.0.1",
	} {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()
			cfg := mutualTLSConfig(t, addr)
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "not on loopback") {
				t.Errorf("Validate() = %v, want the plaintext listener refused", err)
			}
			cfg.Server.Mode = "relay"
			cfg.Relay.UpstreamHost = "upstream:30344"
			err = Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "not on loopback") {
				t.Errorf("Validate() in relay mode = %v, want the plaintext listener refused", err)
			}
			// Without client verification the same listener stays the
			// operator's decision, as long as it can be bound at all.
			cfg = mutualTLSConfig(t, addr)
			cfg.Server.TLSCheckPeer = false
			err = Validate(cfg)
			refusal := ""
			if host, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
				refusal = "not a host:port address"
			} else if host == "*" {
				refusal = "wildcard"
			}
			switch {
			case refusal != "":
				if err == nil || !strings.Contains(err.Error(), refusal) {
					t.Errorf("Validate() without tls_check_peer = %v, want the address refused", err)
				}
			case err != nil:
				t.Errorf("Validate() without tls_check_peer = %v, want nil", err)
			}
		})
	}
}

// Not parallel: it captures the default logger.
func TestCheckPeerWithLoopbackPlaintextListenerWarns(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const warning = "does not cover the plaintext listener"
	for _, addr := range []string{
		"127.0.0.1:30343",
		"127.255.0.9:30343",
		"[::1]:30343",
		"[::ffff:127.0.0.1]:30343",
		"localhost:30343",
		"LocalHost:30343",
	} {
		t.Run(addr, func(t *testing.T) {
			cfg := mutualTLSConfig(t, addr)
			logged.Reset()
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if !strings.Contains(logged.String(), warning) {
				t.Errorf("no warning about the plaintext listener; logged: %q", logged.String())
			}
		})
	}
	t.Run("TLSOnlyDoesNotWarn", func(t *testing.T) {
		cfg := mutualTLSConfig(t, "")
		logged.Reset()
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate() = %v, want nil", err)
		}
		if strings.Contains(logged.String(), warning) {
			t.Errorf("TLS-only config warned about a plaintext listener: %q", logged.String())
		}
	})
}
