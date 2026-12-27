// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/certtrust.go
package logshell

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrNoTrustedUserCA reports that the configuration names no user CA, so no
// certificate can name anybody.
var ErrNoTrustedUserCA = errors.New("trusted_user_ca_keys is not set")

// VerifyAuthInfo sets auth.Verified when auth carries a user certificate signed
// by one of the keys in the trusted_user_ca_keys file, and returns the reason
// when a certificate cannot be verified. Anything that is not a certificate
// names nobody and is left alone.
//
// The file and its directory must belong to ownerUID and be writable by nobody
// else; production passes RequiredOwnerUID. A session user who could write it
// could trust a CA of their own.
//
// The certificate's validity window is deliberately not compared with the clock.
// sshd did that when the connection authenticated, and a connection (and a
// multiplexed session on it) may outlive the certificate. Expiry enforcement is
// CertificateDeadline's job.
//
// A verified signature proves that the CA issued the certificate, not that this
// session authenticated with it: certificates are not secret. That rests on
// SSH_USER_AUTH naming the file sshd wrote.
func (c *Config) VerifyAuthInfo(auth *AuthInfo, ownerUID uint32) error {
	auth.Verified = false
	if auth.Method != AuthMethodCert {
		return nil
	}
	cert := auth.Certificate
	if cert == nil {
		return errors.New("no certificate to verify")
	}
	if c.TrustedUserCAKeys == "" {
		return ErrNoTrustedUserCA
	}
	trusted, err := loadTrustedUserCAKeys(c.TrustedUserCAKeys, ownerUID)
	if err != nil {
		return err
	}
	if cert.CertType != ssh.UserCert {
		return errors.New("not a user certificate")
	}
	signer := cert.SignatureKey.Marshal()
	if !slices.ContainsFunc(trusted, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), signer) }) {
		return fmt.Errorf("signing CA %s is not in %s", ssh.FingerprintSHA256(cert.SignatureKey), c.TrustedUserCAKeys)
	}
	checker := ssh.CertChecker{
		// sshd has already applied the critical options; an unknown one is no
		// reason to doubt who the certificate names.
		SupportedCriticalOptions: slices.Collect(maps.Keys(cert.CriticalOptions)),
		Clock: func() time.Time {
			return time.Unix(int64(cert.ValidAfter), 0) // #nosec G115 -- a value out of range is rejected by CheckCert
		},
	}
	principal := ""
	if len(cert.ValidPrincipals) > 0 {
		principal = cert.ValidPrincipals[0]
	}
	if err := checker.CheckCert(principal, cert); err != nil {
		return fmt.Errorf("verify certificate: %w", err)
	}
	auth.Verified = true
	return nil
}

// loadTrustedUserCAKeys reads a file in the format of sshd's TrustedUserCAKeys:
// one public key per line, with empty lines and # comments. As in sshd, a line
// that does not parse is skipped.
func loadTrustedUserCAKeys(path string, ownerUID uint32) ([]ssh.PublicKey, error) {
	if err := CheckPerms(path, ownerUID); err != nil {
		return nil, fmt.Errorf("trusted_user_ca_keys: %w", err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- named by the root-owned configuration, ownership checked above
	if err != nil {
		return nil, fmt.Errorf("trusted_user_ca_keys: %w", err)
	}
	var keys []ssh.PublicKey
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("trusted_user_ca_keys: %s holds no public key", path)
	}
	return keys, nil
}
