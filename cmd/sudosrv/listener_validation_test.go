// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -validate and -dry-run are what an operator runs before a restart, so both
// have to refuse a plaintext listener that undoes tls_check_peer.
func TestValidationFlagsRefuseExposedPlaintextWithCheckPeer(t *testing.T) {
	cert, key := writeKeyPair(t, t.TempDir(), "server")
	write := func(t *testing.T, plaintext string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := fmt.Sprintf("server:\n  listen_address: %q\n  listen_address_tls: \"0.0.0.0:30344\"\n"+
			"  tls_cert_file: %s\n  tls_key_file: %s\n  tls_check_peer: true\n  tls_cacert_file: %s\n",
			plaintext, cert, key, cert)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return path
	}
	flags := func(path string, validate, dryRun bool) *CommandLineFlags {
		level := ""
		return &CommandLineFlags{ConfigFile: &path, LogLevel: &level, Validate: &validate, DryRun: &dryRun}
	}

	exposed := write(t, "0.0.0.0:30343")
	for name, f := range map[string]*CommandLineFlags{
		"Validate": flags(exposed, true, false),
		"DryRun":   flags(exposed, false, true),
	} {
		t.Run(name, func(t *testing.T) {
			err := runApplication(f)
			if _, ok := errors.AsType[*configError](err); !ok || !strings.Contains(err.Error(), "tls_check_peer") {
				t.Errorf("runApplication() = %v, want a configuration error about tls_check_peer", err)
			}
		})
	}

	if err := runApplication(flags(write(t, "127.0.0.1:30343"), true, false)); err != nil {
		t.Errorf("-validate with a loopback plaintext listener = %v, want nil", err)
	}
}
