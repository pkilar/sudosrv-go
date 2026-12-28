// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/ciphernames.go
package server

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
	"sudosrv/internal/config"
)

// CheckTLS12CipherNames refuses a TLS 1.3 suite in server.tls_ciphers_v12. The
// setting selects TLS 1.2 suites alone, so such a name has no effect, and a list
// of nothing else leaves TLS 1.2 with no suite to negotiate. Which TLS 1.3 suites
// are offered is not configurable. Startup, -validate and a reload all check.
func CheckTLS12CipherNames(cfg *config.Config) error {
	for _, name := range cfg.Server.TLSCiphersV12 {
		for _, suite := range tls.CipherSuites() {
			if strings.EqualFold(strings.TrimSpace(name), suite.Name) &&
				!slices.Contains(suite.SupportedVersions, tls.VersionTLS12) {
				return fmt.Errorf("server.tls_ciphers_v12: %q is a TLS 1.3 cipher suite, and TLS 1.3 suites "+
					"are not configurable: remove it", name)
			}
		}
	}
	return nil
}
