// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/trust.go
package logshell

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// trustEnvironment names the variables crypto/x509 lets replace the host's
// certificate authorities.
var trustEnvironment = []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}

// LoadSystemTrust loads the host's certificate authorities with those variables
// out of the environment. The recorder runs with the environment of the person
// it records, who must not choose which log server it believes. crypto/x509
// reads the store once per process, so this has to come before anything
// verifies a certificate. A configured server.ca_bundle replaces the store and
// is not affected.
//
// The variables are then put back: what is started for the user gets the
// environment it would have had. Nothing else may be reading the environment
// while this runs.
func LoadSystemTrust() (err error) {
	saved := make(map[string]string, len(trustEnvironment))
	defer func() {
		for name, value := range saved {
			if setErr := os.Setenv(name, value); setErr != nil {
				err = errors.Join(err, fmt.Errorf("restore %s: %w", name, setErr))
			}
		}
	}()
	for _, name := range trustEnvironment {
		value, set := os.LookupEnv(name)
		if !set {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			return fmt.Errorf("clear %s: %w", name, err)
		}
		saved[name] = value
	}
	// Nothing to keep out: the store can be loaded when it is first needed.
	if len(saved) == 0 {
		return nil
	}
	if _, err := x509.SystemCertPool(); err != nil {
		return fmt.Errorf("load the system certificate authorities: %w", err)
	}
	return nil
}
