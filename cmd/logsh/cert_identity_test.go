package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"sudosrv/internal/logshell"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// The forced-command entry point names the human only from a certificate a
// configured CA signed, read from a file sshd could have written.
func TestEntrySessionIdentityNeedsATrustedCertificate(t *testing.T) {
	ca := newSigner(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "user_ca")
	if err := os.WriteFile(caFile, ssh.MarshalAuthorizedKey(ca.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	authFile := func(t *testing.T, signer ssh.Signer) string {
		t.Helper()
		cert := &ssh.Certificate{
			Key: newSigner(t).PublicKey(), CertType: ssh.UserCert, KeyId: "victim@CORP",
			ValidPrincipals: []string{"root"}, ValidBefore: ssh.CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, signer); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "sshauth")
		line := append([]byte("publickey "), ssh.MarshalAuthorizedKey(cert)...)
		if err := os.WriteFile(path, line, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(authFile(t, ca), link); err != nil {
		t.Fatal(err)
	}
	trusting := &logshell.Config{TrustedUserCAKeys: caFile}
	uid := uint32(os.Getuid())

	for name, tc := range map[string]struct {
		cfg  *logshell.Config
		path string
		want string
	}{
		"self-signed":            {trusting, authFile(t, newSigner(t)), "me"},
		"no CA configured":       {&logshell.Config{}, authFile(t, ca), "me"},
		"fallback configuration": {logshell.FallbackConfig(), authFile(t, ca), "me"},
		"planted symbolic link":  {trusting, link, "me"},
		"signed by the CA":       {trusting, authFile(t, ca), "victim@CORP"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SSH_USER_AUTH", tc.path)
			meta := logshell.SessionMeta{SubmitUser: "me"}
			meta.ApplyAuthInfo(sessionInfoFromEnv(tc.cfg, uid), nil)
			if meta.SubmitUser != tc.want {
				t.Errorf("submituser = %q, want %q", meta.SubmitUser, tc.want)
			}
		})
	}
}
