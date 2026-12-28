// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/authinfo.go
package logshell

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// Authentication methods recorded with a session.
const (
	// AuthMethodCert means an SSH certificate authenticated the session, so a
	// human is named in its key ID.
	AuthMethodCert = "publickey-cert"
	// AuthMethodCertUnverified is what a session record says when a
	// certificate was presented that could not be checked against a configured
	// user CA. Nothing in it is attributed to anybody.
	AuthMethodCertUnverified = "publickey-cert-unverified"
	// AuthMethodKey means a plain public key did. Under the certificate design
	// this is the break-glass account or a key the fallback audit missed, and it
	// is worth alerting on rather than treating as normal.
	AuthMethodKey = "publickey"
)

// AuthInfo is the credential that opened this session.
//
// It exists because direct root login destroys the attribution sudo gets for
// free: the account is root, and the only place a human's name survives is the
// certificate. sshd writes the credentials it accepted to the file named by
// SSH_USER_AUTH when ExposeAuthInfo is on, and this is that file, parsed.
type AuthInfo struct {
	Certificate *ssh.Certificate

	// Verified reports that Certificate's signature was checked against a
	// configured user CA, and its validity against the clock
	// (Config.VerifyAuthInfo). ParseAuthInfo never sets it:
	// without that check a certificate is only a claim, and ApplyAuthInfo
	// records it as one instead of naming anybody from it.
	Verified bool

	// Method is one of the AuthMethod* constants, or "" when nothing was read.
	Method string

	// KeyID is the certificate's key ID: the human, typically a Kerberos
	// principal. Empty for a plain key.
	KeyID string

	// Serial is the certificate serial, the join key between the CA's issuance
	// log and this host's sshd auth log.
	Serial uint64

	// Principals are the certificate's valid principals, e.g. root-web.
	Principals []string

	// CAFingerprint identifies the signing CA, which is what distinguishes a
	// normal issuance from the emergency CA.
	CAFingerprint string

	// KeyFingerprint identifies the presented credential itself, and is the only
	// identifier available when it was a plain key.
	KeyFingerprint string

	// ValidAfter and ValidBefore bound the certificate's validity, in seconds
	// since the epoch. ValidBefore and Extensions also carry the CA-signed
	// session expiry policy.
	ValidAfter  uint64
	ValidBefore uint64
	Extensions  map[string]string
}

// TerminateOnCertExpiryExtension opts a certificate into session termination.
// It is a flag: its value must be empty.
const TerminateOnCertExpiryExtension = "terminate-on-cert-expiry@cerberus"

// CertificateDeadline returns the expiry deadline only for an opted-in SSH
// certificate. Infinite validity has no deadline. An expired or malformed
// policy must be refused independently of the recording failure policy.
func (a AuthInfo) CertificateDeadline(now time.Time) (time.Time, error) {
	value, enabled := a.Extensions[TerminateOnCertExpiryExtension]
	if a.Method != AuthMethodCert || !enabled {
		return time.Time{}, nil
	}
	if value != "" {
		return time.Time{}, fmt.Errorf("%s must have an empty value", TerminateOnCertExpiryExtension)
	}
	if a.ValidBefore == ssh.CertTimeInfinity {
		return time.Time{}, nil
	}
	if a.ValidBefore > math.MaxInt64 {
		return time.Time{}, errors.New("certificate expiry timestamp is out of range")
	}
	deadline := time.Unix(int64(a.ValidBefore), 0)
	if !now.Before(deadline) {
		return time.Time{}, errors.New("SSH certificate has expired")
	}
	return deadline, nil
}

// ErrNoCredential reports that nothing in the auth-info file parsed as a public
// credential.
var ErrNoCredential = errors.New("no public credential found")

// maxAuthInfoBytes bounds the auth-info file. sshd writes one line for each
// authentication method that succeeded.
const maxAuthInfoBytes = 64 << 10

// ReadAuthInfo parses the file sshd names in SSH_USER_AUTH.
//
// Only a file that looks like the one sshd wrote is read. sshd creates it with
// mkstemp while running as the authenticating user, so it is a regular file,
// not a symbolic link, owned by that user (or by root) and writable by nobody
// else. Those checks keep out a file another account planted; they cannot keep
// out one the session user made, which is why a certificate also has to verify
// (Config.VerifyAuthInfo) before it names anybody.
//
// Every failure here is reportable, never fatal. The caller logs at crit and
// carries on: a session recorded without attribution is enormously better than a
// session refused because attribution could not be read, and refusing would put
// a file sshd wrote on the critical path of every root login.
func ReadAuthInfo(path string) (AuthInfo, error) {
	return readAuthInfo(path, os.Getuid())
}

// readAuthInfo is ReadAuthInfo with the session user's uid as a parameter, so
// the ownership rule can be tested without a second account.
func readAuthInfo(path string, uid int) (AuthInfo, error) {
	if path == "" {
		return AuthInfo{}, errors.New("SSH_USER_AUTH is not set (is ExposeAuthInfo enabled?)")
	}
	// O_NONBLOCK so that a FIFO named here cannot hang the login before the
	// type check below refuses it.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- the environment names it; checked below and read with the session user's own permissions
	if err != nil {
		return AuthInfo{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // opened read-only

	st, err := f.Stat()
	if err != nil {
		return AuthInfo{}, fmt.Errorf("stat %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return AuthInfo{}, fmt.Errorf("%s is not a regular file", path)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return AuthInfo{}, fmt.Errorf("cannot determine ownership of %s on this platform", path)
	}
	if sys.Uid != 0 && int(sys.Uid) != uid {
		return AuthInfo{}, fmt.Errorf("%s is owned by uid %d, not by root or uid %d: sshd did not write it", path, sys.Uid, uid)
	}
	if perm := st.Mode().Perm(); perm&0o022 != 0 {
		return AuthInfo{}, fmt.Errorf("%s is writable by group or other (mode %04o): sshd did not write it", path, perm)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAuthInfoBytes+1))
	if err != nil {
		return AuthInfo{}, fmt.Errorf("read %s: %w", path, err)
	}
	if len(raw) > maxAuthInfoBytes {
		return AuthInfo{}, fmt.Errorf("%s is larger than %d bytes", path, maxAuthInfoBytes)
	}
	return ParseAuthInfo(raw)
}

// ParseAuthInfo parses auth-info content. Split from ReadAuthInfo so the format
// can be tested without a file.
//
// Each line is "<method> <keytype> <base64>". The method field is not matched
// against a list: OpenSSH has added method names over time, and a line whose
// third field decodes to a public key is a credential whatever the first field
// says. A line that does not decode is skipped rather than failing the file,
// because one unparseable line must not discard a certificate on the next.
//
// A certificate always wins over a plain key, regardless of order: only the
// certificate names a human, which is the entire purpose of reading this.
func ParseAuthInfo(raw []byte) (AuthInfo, error) {
	var plain AuthInfo
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil {
			continue
		}
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			continue
		}
		if cert, ok := pub.(*ssh.Certificate); ok {
			return AuthInfo{
				Certificate:    cert,
				Method:         AuthMethodCert,
				KeyID:          cert.KeyId,
				Serial:         cert.Serial,
				Principals:     cert.ValidPrincipals,
				CAFingerprint:  ssh.FingerprintSHA256(cert.SignatureKey),
				KeyFingerprint: ssh.FingerprintSHA256(cert),
				ValidAfter:     cert.ValidAfter,
				ValidBefore:    cert.ValidBefore,
				Extensions:     cert.Extensions,
			}, nil
		}
		if plain.Method == "" {
			plain = AuthInfo{Method: AuthMethodKey, KeyFingerprint: ssh.FingerprintSHA256(pub)}
		}
	}
	if plain.Method != "" {
		return plain, nil
	}
	return AuthInfo{}, ErrNoCredential
}
