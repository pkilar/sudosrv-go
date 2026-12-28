// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/tls_trust_test.go
package config

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func suiteIsAEAD(name string) bool {
	return strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20_POLY1305")
}

// No spelling of a CBC suite is selectable, alone or among acceptable suites,
// and the refusal says why.
func TestCipherSuitesRefusesCBC(t *testing.T) {
	const aead = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	var cbc []string
	for _, cs := range tls.CipherSuites() {
		if strings.Contains(cs.Name, "_CBC_") {
			cbc = append(cbc, cs.Name)
		}
	}
	if len(cbc) == 0 {
		t.Fatal("crypto/tls reports no CBC suite; this test no longer checks anything")
	}
	for _, name := range cbc {
		for label, list := range map[string][]string{
			"alone":       {name},
			"after AEAD":  {aead, name},
			"before AEAD": {name, aead},
			"lower case":  {strings.ToLower(name)},
			"padded":      {" " + name + "\t"},
		} {
			ids, err := CipherSuites(list)
			if err == nil || !strings.Contains(err.Error(), "CBC mode") {
				t.Errorf("CipherSuites(%s %s) = %v, %v; want an error naming CBC mode", name, label, ids, err)
			}
		}
	}
	for _, cs := range tls.InsecureCipherSuites() {
		if ids, err := CipherSuites([]string{cs.Name}); err == nil {
			t.Errorf("CipherSuites(%s) = %v, want an error", cs.Name, ids)
		}
	}
}

// An unset list must not mean Go's default, which includes CBC suites.
func TestCipherSuitesUnsetMeansAEADOnly(t *testing.T) {
	byID := make(map[uint16]*tls.CipherSuite)
	var want []uint16
	for _, cs := range tls.CipherSuites() {
		byID[cs.ID] = cs
		if suiteIsAEAD(cs.Name) && slices.Contains(cs.SupportedVersions, tls.VersionTLS12) {
			want = append(want, cs.ID)
		}
	}
	for label, list := range map[string][]string{"nil": nil, "empty": {}} {
		got, err := CipherSuites(list)
		if err != nil {
			t.Fatalf("CipherSuites(%s) error = %v", label, err)
		}
		if !slices.Equal(got, want) {
			names := make([]string, 0, len(got))
			for _, id := range got {
				names = append(names, byID[id].Name)
			}
			t.Errorf("CipherSuites(%s) = %v, want every TLS 1.2 AEAD suite (%d of them)", label, names, len(want))
		}
	}
}

func TestCipherSuitesAcceptsEveryAEADSuite(t *testing.T) {
	for _, cs := range tls.CipherSuites() {
		if !suiteIsAEAD(cs.Name) {
			continue
		}
		ids, err := CipherSuites([]string{cs.Name})
		if err != nil || !slices.Equal(ids, []uint16{cs.ID}) {
			t.Errorf("CipherSuites(%s) = %v, %v; want [%d]", cs.Name, ids, err, cs.ID)
		}
	}
}

// Client certificate checking against the system trust store accepts any
// publicly issued certificate, so it has to be asked for.
func TestValidateClientCertificateTrustAnchors(t *testing.T) {
	const listener = "server:\n  mode: local\n  listen_address_tls: \"127.0.0.1:30344\"\n" +
		"  tls_cert_file: /etc/sudosrv/server.crt\n  tls_key_file: /etc/sudosrv/server.key\n"
	for _, tc := range []struct {
		name    string
		extra   string
		wantErr bool
	}{
		{name: "no bundle", extra: "  tls_check_peer: true\n", wantErr: true},
		{name: "empty bundle path", extra: "  tls_check_peer: true\n  tls_cacert_file: \"\"\n", wantErr: true},
		{name: "system roots refused explicitly", extra: "  tls_check_peer: true\n  tls_check_peer_system_roots: false\n", wantErr: true},
		{name: "relay bundle does not count", extra: "  tls_check_peer: true\nrelay:\n  tls_cacert_file: /etc/sudosrv/up.pem\n", wantErr: true},
		{name: "named bundle", extra: "  tls_check_peer: true\n  tls_cacert_file: /etc/sudosrv/ca.pem\n"},
		{name: "system roots asked for", extra: "  tls_check_peer: true\n  tls_check_peer_system_roots: true\n"},
		{name: "bundle and system roots", extra: "  tls_check_peer: true\n  tls_cacert_file: /etc/sudosrv/ca.pem\n  tls_check_peer_system_roots: true\n"},
		{name: "no client certificates", extra: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(listener+tc.extra), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			err = Validate(cfg)
			if !tc.wantErr {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "tls_check_peer_system_roots") {
				t.Errorf("Validate() = %v, want a refusal naming tls_check_peer_system_roots", err)
			}
		})
	}
}
