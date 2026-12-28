// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A TLS 1.3 suite named among the TLS 1.2 ones is refused when the
// configuration is loaded.
func TestTLS13SuiteAmongTLS12CiphersIsRefused(t *testing.T) {
	dir := t.TempDir()
	load := func(t *testing.T, ciphers string) error {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := "server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n  tls_ciphers_v12: " + ciphers +
			"\nlocal_storage:\n  log_directory: \"" + dir + "\"\neventlog:\n  log_type: none\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		level, validate, dryRun := "", true, false
		return runApplication(&CommandLineFlags{ConfigFile: &path, LogLevel: &level, Validate: &validate, DryRun: &dryRun})
	}
	for _, ciphers := range []string{
		"[TLS_AES_128_GCM_SHA256]",
		"[TLS_AES_256_GCM_SHA384]",
		"[TLS_CHACHA20_POLY1305_SHA256]",
		"[\" tls_aes_128_gcm_sha256 \"]",
		"[TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256]",
	} {
		err := load(t, ciphers)
		if _, ok := errors.AsType[*configError](err); !ok || !strings.Contains(err.Error(), "not configurable") {
			t.Errorf("%s: got %v, want a configuration error saying TLS 1.3 suites are not configurable", ciphers, err)
		}
	}
	for _, ciphers := range []string{
		"[]",
		"[TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]",
		"[TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256]",
	} {
		if err := load(t, ciphers); err != nil {
			t.Errorf("%s: %v", ciphers, err)
		}
	}
}
