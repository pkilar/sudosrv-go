// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newRSAPrivateCA is newPrivateCA with an RSA server key, the common kind.
func newRSAPrivateCA(t *testing.T) privateCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	self := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "log server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, self, self, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privateCA{bundle: bundle, server: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// The user sets their own environment, so it must not configure the runtime of
// the process that records them: GODEBUG alone can make the handshake with the
// log server fail, and with it the recording.
func TestUserEnvironmentDoesNotConfigureTheRecordersTLS(t *testing.T) {
	ca := newRSAPrivateCA(t)
	const setting = "tlsmaxrsasize=1024"
	for name, unrecorded := range map[string]bool{"recorded": false, "unrecorded": true} {
		t.Run(name, func(t *testing.T) {
			addr, handshakes := ca.listen(t)
			env := []string{loginServerEnv + "=" + addr + "(tls)", trustBundleEnv + "=" + ca.bundle,
				trustFailOpenEnv + "=1", "GODEBUG=" + setting}
			if unrecorded {
				env = append(env, loginUnrecordedEnv+"=1")
			}
			out := login(t, env...)
			if !unrecorded {
				if err := handshake(t, handshakes, out); err != nil {
					t.Errorf("the user's GODEBUG=%s broke the handshake: %v\n%s", setting, err, out)
				}
			}
			// The command has the environment it would have had.
			if want := "runtime-vars=" + setting + "|0"; !strings.HasSuffix(out, want) {
				t.Errorf("the command did not print %q:\n%s", want, out)
			}
		})
	}
}
