// SPDX-License-Identifier: Apache-2.0

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
)

// A reload that names a TLS 1.3 suite among the TLS 1.2 ones is rejected.
func TestReloadRefusesTLS13SuiteAmongTLS12Ciphers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n" +
		"  tls_ciphers_v12: [TLS_AES_128_GCM_SHA256]\n" +
		"local_storage:\n  log_directory: \"" + t.TempDir() + "\"\neventlog:\n  log_type: none\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	s := &Server{configPath: path}
	s.config.Store(&config.Config{})
	_, _, err := s.buildReload()
	if err == nil || !strings.Contains(err.Error(), "not configurable") {
		t.Errorf("buildReload = %v, want TLS 1.3 suites refused", err)
	}
}
