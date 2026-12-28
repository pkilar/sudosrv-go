// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/submithost_test.go
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSubmitHostNeedsCheckPeer(t *testing.T) {
	const tlsServer = "server:\n  mode: local\n  listen_address_tls: \"127.0.0.1:30344\"\n" +
		"  tls_cert_file: /etc/x.pem\n  tls_key_file: /etc/x.key\n"
	cases := map[string]struct {
		keys          string
		enabled, fail bool
	}{
		"off by default":           {keys: ""},
		"with client certificates": {keys: "  tls_check_peer: true\n  tls_cacert_file: /etc/x.ca\n  tls_check_submithost: true\n", enabled: true},
		"without them":             {keys: "  tls_check_submithost: true\n", enabled: true, fail: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tlsServer+tc.keys), 0600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Server.TLSCheckSubmitHost != tc.enabled {
				t.Errorf("TLSCheckSubmitHost = %v, want %v", cfg.Server.TLSCheckSubmitHost, tc.enabled)
			}
			err = Validate(cfg)
			if tc.fail != (err != nil) || (err != nil && !strings.Contains(err.Error(), "tls_check_submithost")) {
				t.Errorf("Validate() = %v, want failure %v", err, tc.fail)
			}
		})
	}
}
