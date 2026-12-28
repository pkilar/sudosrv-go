// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/system_trust_test.go
package logshell

import (
	"os"
	"testing"
)

// What is started for the user afterwards gets the trust variables as they
// were: set, set to nothing, or not set at all.
func TestLoadSystemTrustLeavesTheEnvironmentAsItWas(t *testing.T) {
	for name, tc := range map[string]struct{ file, dir *string }{
		"neither set":   {},
		"one set":       {file: new("/srv/ca.pem")},
		"set but empty": {file: new(""), dir: new("")},
		"both set":      {file: new("/srv/ca.pem"), dir: new("/srv/a:/srv/b")},
	} {
		t.Run(name, func(t *testing.T) {
			for env, value := range map[string]*string{"SSL_CERT_FILE": tc.file, "SSL_CERT_DIR": tc.dir} {
				t.Setenv(env, "") // restores what was there when the test ends
				if value != nil {
					t.Setenv(env, *value)
				} else if err := os.Unsetenv(env); err != nil {
					t.Fatal(err)
				}
			}
			if err := LoadSystemTrust(); err != nil {
				t.Fatal(err)
			}
			for env, want := range map[string]*string{"SSL_CERT_FILE": tc.file, "SSL_CERT_DIR": tc.dir} {
				got, set := os.LookupEnv(env)
				if set != (want != nil) || want != nil && got != *want {
					t.Errorf("%s = %q (set %v) afterwards, want it as before", env, got, set)
				}
			}
		})
	}
}
