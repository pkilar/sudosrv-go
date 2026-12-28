// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/cert_trust_test.go
package logshell

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// authFile writes what sshd would write for cert, and returns its path.
func authFile(t *testing.T, cert *ssh.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sshauth")
	writeFileMode(t, path, "publickey "+certText(cert), 0o600)
	return path
}

func writeFileMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile is subject to the umask; the mode is the thing under test.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// caConfig returns a configuration trusting exactly the given CA file content,
// held in a directory only this user can write.
func caConfig(t *testing.T, content string) *Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "user_ca")
	writeFileMode(t, path, content, 0o644)
	return &Config{TrustedUserCAKeys: path}
}

func pubLine(s ssh.Signer) string { return string(ssh.MarshalAuthorizedKey(s.PublicKey())) }

// attributed runs a certificate through the steps a forced-command session
// takes and returns the resulting submituser and info values.
func attributed(t *testing.T, cfg *Config, cert *ssh.Certificate) (string, map[string]string, error) {
	t.Helper()
	auth, err := ReadAuthInfo(authFile(t, cert))
	if err != nil {
		t.Fatalf("ReadAuthInfo: %v", err)
	}
	verr := cfg.VerifyAuthInfo(&auth, uint32(os.Getuid()))
	meta := SessionMeta{User: "root", SubmitUser: "root"}
	meta.ApplyAuthInfo(SessionInfo{Auth: auth}, nil)
	values := map[string]string{}
	for _, m := range meta.InfoMessages() {
		values[m.Key] = m.GetStrval()
	}
	return meta.SubmitUser, values, verr
}

func assertNamesNobody(t *testing.T, user string, values map[string]string, verr error) {
	t.Helper()
	if verr == nil {
		t.Error("VerifyAuthInfo accepted the certificate")
	}
	if user != "root" {
		t.Errorf("submituser = %q, want it unchanged", user)
	}
	for key := range values {
		if strings.HasPrefix(key, "logsh_cert_") || key == "logsh_auth_key" {
			t.Errorf("unverified certificate sent the attribution key %s", key)
		}
	}
	if got := values["logsh_auth_method"]; got != AuthMethodCertUnverified {
		t.Errorf("logsh_auth_method = %q, want %q", got, AuthMethodCertUnverified)
	}
	// The claim is still kept, under a name nobody can read as attribution.
	if got := values["logsh_unverified_cert_keyid"]; got != "person" {
		t.Errorf("logsh_unverified_cert_keyid = %q, want person", got)
	}
}

func TestOnlyACertificateFromATrustedCANamesTheHuman(t *testing.T) {
	f := newCertFactory(t)
	later := time.Now().Add(time.Hour)
	genuine := f.make(later, nil, nil)
	selfMade := f.make(later, nil, f.signer)
	otherCA := f.make(later, nil, newTestSigner())

	// Signed by the trusted CA, then edited: the signature no longer covers it.
	tampered := *f.make(later, func(c *ssh.Certificate) { c.KeyId = "somebody" }, nil)
	tampered.KeyId = "person"
	// The trusted CA named as signer of a certificate it did not sign.
	borrowed := *f.make(later, nil, newTestSigner())
	borrowed.SignatureKey = f.ca.PublicKey()
	host := f.make(later, func(c *ssh.Certificate) { c.CertType = ssh.HostCert }, nil)

	trusting := caConfig(t, pubLine(f.ca))
	for name, tc := range map[string]struct {
		cfg  *Config
		cert *ssh.Certificate
	}{
		"signed by its own key":      {trusting, selfMade},
		"signed by another CA":       {trusting, otherCA},
		"edited after signing":       {trusting, &tampered},
		"borrowed CA name":           {trusting, &borrowed},
		"host certificate":           {trusting, host},
		"no CA configured":           {&Config{}, genuine},
		"CA file missing":            {&Config{TrustedUserCAKeys: filepath.Join(t.TempDir(), "absent")}, genuine},
		"CA file holds no key":       {caConfig(t, "# nothing\nnot a key\n"), genuine},
		"CA file for some other key": {caConfig(t, pubLine(newTestSigner())), genuine},
		// Anybody can hold a copy of a certificate that has run out.
		"expired":       {trusting, f.make(time.Now().Add(-time.Hour), nil, nil)},
		"not yet valid": {trusting, f.make(later, func(c *ssh.Certificate) { c.ValidAfter = uint64(time.Now().Add(time.Minute).Unix()) }, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			user, values, err := attributed(t, tc.cfg, tc.cert)
			assertNamesNobody(t, user, values, err)
		})
	}

	// sshd accepted these; the certificate still says who authenticated.
	for name, cert := range map[string]*ssh.Certificate{
		"current": genuine,
		"with critical options": f.make(later, func(c *ssh.Certificate) {
			c.CriticalOptions = map[string]string{"source-address": "10.0.0.0/8", "force-command": "/usr/sbin/logsh-entry", "new-option@example": ""}
		}, nil),
	} {
		t.Run("trusted/"+name, func(t *testing.T) {
			// A second CA and a comment, as during a CA rotation.
			cfg := caConfig(t, "# old\n"+pubLine(newTestSigner())+"\n# new\n"+pubLine(f.ca))
			user, values, err := attributed(t, cfg, cert)
			if err != nil {
				t.Fatalf("VerifyAuthInfo: %v", err)
			}
			if user != "person" {
				t.Errorf("submituser = %q, want person", user)
			}
			if values["logsh_auth_method"] != AuthMethodCert || values["logsh_cert_keyid"] != "person" {
				t.Errorf("record = %v, want the certificate attributed", values)
			}
			if _, ok := values["logsh_unverified_cert_keyid"]; ok {
				t.Error("a verified certificate was also recorded as unverified")
			}
		})
	}
}

// A CA file somebody else can write would let them trust a CA of their own.
func TestUserCAFileMustBeProtected(t *testing.T) {
	f := newCertFactory(t)
	cert := f.make(time.Now().Add(time.Hour), nil, nil)
	uid := uint32(os.Getuid())
	verify := func(cfg *Config, owner uint32) error {
		auth := AuthInfo{Method: AuthMethodCert, Certificate: cert, Verified: true}
		err := cfg.VerifyAuthInfo(&auth, owner)
		if err != nil && auth.Verified {
			t.Error("Verified survived a failed verification")
		}
		return err
	}
	cfg := caConfig(t, pubLine(f.ca))
	if err := verify(cfg, uid); err != nil {
		t.Fatalf("protected CA file refused: %v", err)
	}
	if err := verify(cfg, uid+1); err == nil {
		t.Error("CA file of another owner accepted")
	}
	if err := os.Chmod(cfg.TrustedUserCAKeys, 0o664); err != nil {
		t.Fatal(err)
	}
	if err := verify(cfg, uid); err == nil {
		t.Error("group-writable CA file accepted")
	}
	if err := os.Chmod(cfg.TrustedUserCAKeys, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(cfg.TrustedUserCAKeys), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := verify(cfg, uid); err == nil {
		t.Error("CA file in a world-writable directory accepted")
	}
	if err := (&Config{}).VerifyAuthInfo(&AuthInfo{Method: AuthMethodCert, Certificate: cert}, uid); !errors.Is(err, ErrNoTrustedUserCA) {
		t.Errorf("err = %v, want ErrNoTrustedUserCA", err)
	}
}

func TestTrustedUserCAKeysSettingIsValidatedAndWarnedAbout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TrustedUserCAKeys = "relative/ca.pub"
	if err := cfg.Validate(); err == nil {
		t.Error("relative trusted_user_ca_keys accepted")
	}
	mentions := func(c *Config) bool {
		return strings.Contains(strings.Join(c.Warnings(), "\n"), "trusted_user_ca_keys")
	}
	cfg.TrustedUserCAKeys = ""
	if mentions(cfg) {
		t.Error("warned about a CA on a configuration that does not use the forced command")
	}
	cfg.ForceCommand.Shell = "/bin/bash"
	if !mentions(cfg) {
		t.Error("no warning: forced-command sessions would name nobody")
	}
	cfg.TrustedUserCAKeys = filepath.Join(t.TempDir(), "absent")
	if !mentions(cfg) {
		t.Error("no warning about an unreadable CA file")
	}
}

// Only the file sshd wrote is read: a regular file of the session user's (or
// root's) that nobody else can write.
func TestAuthInfoFileMustBeTheOneSshdWrote(t *testing.T) {
	f := newCertFactory(t)
	genuine := authFile(t, f.make(time.Now().Add(time.Hour), nil, nil))
	dir := t.TempDir()

	link := filepath.Join(dir, "link")
	if err := os.Symlink(genuine, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(genuine)
	if err != nil {
		t.Fatal(err)
	}
	groupWritable := filepath.Join(dir, "group")
	writeFileMode(t, groupWritable, string(content), 0o620)
	worldWritable := filepath.Join(dir, "world")
	writeFileMode(t, worldWritable, string(content), 0o602)
	huge := filepath.Join(dir, "huge")
	writeFileMode(t, huge, string(content)+strings.Repeat("\n", maxAuthInfoBytes), 0o600)

	for name, path := range map[string]string{
		"symbolic link": link, "fifo": fifo, "directory": dir, "device": "/dev/null",
		"group writable": groupWritable, "world writable": worldWritable, "oversized": huge,
	} {
		t.Run(name, func(t *testing.T) {
			if auth, err := ReadAuthInfo(path); err == nil {
				t.Errorf("read %s: method %q key ID %q", path, auth.Method, auth.KeyID)
			}
		})
	}
	// A FIFO somebody is still writing to would hold the login open, and hands
	// over whatever its writer chose.
	t.Run("fifo with a writer", func(t *testing.T) {
		w, err := os.OpenFile(fifo, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := ReadAuthInfo(fifo)
			done <- err
		}()
		select {
		case err = <-done:
			_ = w.Close()
		case <-time.After(5 * time.Second):
			_ = w.Close()
			err = <-done
			t.Error("ReadAuthInfo blocked on a FIFO")
		}
		if err == nil {
			t.Error("a certificate was read from a FIFO")
		}
	})
	t.Run("another account's file", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("every file this test writes is root's, which is allowed")
		}
		if _, err := readAuthInfo(genuine, os.Getuid()+1); err == nil {
			t.Error("a file owned by neither root nor the session user was read")
		}
	})
	if auth, err := ReadAuthInfo(genuine); err != nil || auth.KeyID != "person" {
		t.Errorf("the genuine file: key ID %q, err %v", auth.KeyID, err)
	}
}

// Two names with one uid are one account to the kernel. Listing either records
// sessions of both, whichever name the uid happens to resolve to.
func TestRecordUsersMatchesAccountsSharingAUID(t *testing.T) {
	dir := t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	writeFileMode(t, passwd, "root:x:0:0:root:/root:/bin/sh\n"+
		"toor:x:0:0:second root:/root:/bin/sh\n"+
		"alice:x:1000:1000::/home/alice:/bin/sh\n"+
		"+::::::\n"+
		"backup-alice:x:1000:1000::/home/alice:/bin/sh\n"+
		"bob:x:1001:1001::/home/bob:/bin/sh\n", 0o644)
	load := func(t *testing.T, users, passwdPath string) *Config {
		t.Helper()
		path := filepath.Join(t.TempDir(), "logsh.yaml")
		writeFileMode(t, path, "record_users: "+users+"\n", 0o644)
		cfg, err := loadUnchecked(path, passwdPath)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for name, tc := range map[string]struct {
		listed, user string
		uid          int
		want         bool
	}{
		"listed second name, uid resolves to the first": {"[toor]", "root", 0, true},
		"listed first name, session under the second":   {"[root]", "toor", 0, true},
		"listed second name, no name resolves":          {"[toor]", "", 0, true},
		"ordinary account pair":                         {"[backup-alice]", "alice", 1000, true},
		"uid written out":                               {"['1000']", "backup-alice", 1000, true},
		"name with no local entry":                      {"[ldapuser]", "ldapuser", 5000, true},
		"other uid":                                     {"[toor]", "bob", 1001, false},
		"unresolvable name matches no uid":              {"[ldapuser]", "root", 0, false},
		"nobody":                                        {"[]", "root", 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := load(t, tc.listed, passwd).ShouldRecord(tc.user, tc.uid); got != tc.want {
				t.Errorf("record_users %s: ShouldRecord(%q, %d) = %v, want %v", tc.listed, tc.user, tc.uid, got, tc.want)
			}
		})
	}
	// An unreadable passwd file costs the uid matching, never the name matching
	// and never the configuration.
	cfg := load(t, "[toor]", filepath.Join(dir, "absent"))
	if !cfg.ShouldRecord("toor", 0) {
		t.Error("name matching lost without a passwd file")
	}
}
