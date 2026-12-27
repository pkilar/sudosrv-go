// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/logsh/entry_test.go
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sudosrv/internal/logshell"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSessionInfoFromEnvReadsWhatSshdWrote.
//
// SSH_ORIGINAL_COMMAND and SSH_CONNECTION are set by sshd, not by the client
// directly: PermitUserEnvironment defaults to no and AcceptEnv is a narrow
// allowlist. They are still attacker-INFLUENCED -- the client chooses the
// command -- which is why the command is only ever recorded and passed as one
// -c argument, never parsed for meaning.
func TestSessionInfoFromEnvReadsWhatSshdWrote(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "internal-sftp -l INFO")
	t.Setenv("SSH_CONNECTION", "10.20.30.41 51234 10.20.30.9 22")
	t.Setenv("SSH_USER_AUTH", "")

	got := sessionInfoFromEnv(&logshell.Config{}, logshell.RequiredOwnerUID)
	if got.SSHCommand != "internal-sftp -l INFO" {
		t.Errorf("SSHCommand = %q", got.SSHCommand)
	}
	// Source address and port only. The destination is this host, which the
	// record already names, and carrying it twice is noise.
	if got.SSHClient != "10.20.30.41 51234" {
		t.Errorf("SSHClient = %q, want \"10.20.30.41 51234\"", got.SSHClient)
	}
}

// TestSessionInfoFromEnvSurvivesAnEmptyEnvironment.
//
// Attribution failure warns and proceeds. Nothing here may be fatal: an
// unattributed recording beats no recording, and this code runs before anything
// else in a root session.
func TestSessionInfoFromEnvSurvivesAnEmptyEnvironment(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_USER_AUTH", "")

	got := sessionInfoFromEnv(&logshell.Config{}, logshell.RequiredOwnerUID)
	if got.SSHCommand != "" || got.SSHClient != "" || got.Auth.Method != "" {
		t.Errorf("want a zero SessionInfo, got %+v", got)
	}
}

// TestSessionInfoFromEnvMalformedSshConnection guards against an index panic on
// a value that is not ours to trust the shape of.
func TestSessionInfoFromEnvMalformedSshConnection(t *testing.T) {
	t.Setenv("SSH_USER_AUTH", "")
	t.Setenv("SSH_ORIGINAL_COMMAND", "")
	for _, v := range []string{"10.20.30.41", "", "   ", "a b c d e f g"} {
		t.Setenv("SSH_CONNECTION", v)
		_ = sessionInfoFromEnv(&logshell.Config{}, logshell.RequiredOwnerUID) // must not panic
	}
}

// TestEntryNameDispatchesAwayFromAdmin.
//
// If logsh-entry ever reached the admin flag parser it would print usage and
// exit non-zero, which for a ForceCommand means root cannot log in.
func TestEntryNameDispatchesAwayFromAdmin(t *testing.T) {
	inv := logshell.ParseInvocation([]string{"/usr/sbin/logsh-entry"})
	if inv.IsAdmin() {
		t.Fatal("logsh-entry must not reach runAdmin")
	}
	if !inv.IsEntry() {
		t.Fatal("logsh-entry must be recognised as the entry point")
	}
}

// TestForcedCommandRoutesExec is acceptance tests T-1 and T-2 against
// runForceCommand: every branch execs what it should, no branch falls through
// to an unrecorded shell, and hostile input never reaches a route's argv.
//
// record_users is empty, so each session takes the unrecorded passthrough --
// which is the path that proves routing, since it execs the resolved target
// directly with nothing in between. That passthrough ends in syscall.Exec,
// which replaces the calling process on success, so each case is driven
// through the os.Args[0] re-exec idiom already established by
// TestPassthroughForwardsTargetEnvShell / TestPassthroughHelperProcess in
// main_test.go: the parent re-execs this test binary with -test.run anchored
// exactly to the helper below, and the helper loads the temp config with
// logshell.LoadUnchecked and calls runForceCommand directly with the result.
//
// This deliberately does NOT build the binary and drive it through a
// logsh-entry symlink, and deliberately does NOT go anywhere near
// logshell.Load. runForceCommand takes an already-loaded *logshell.Config
// rather than a path precisely so a test can hand it one built with
// LoadUnchecked -- content validation only, no root-ownership gate -- since an
// unprivileged test process cannot manufacture a root-owned file to satisfy
// Load in the first place (chown to a uid you do not hold requires CAP_CHOWN).
// That gate now lives in main, on the one production path, and stays real:
// internal/logshell's own TestLoadRequiresRootOwnership pins that Load actually
// enforces uid 0. Going through main's actual argv0 dispatch is covered
// separately by TestEntryNameDispatchesAwayFromAdmin, which pins that a
// logsh-entry invocation is recognised as IsEntry() and never reaches
// runAdmin; what happens once runForceCommand has a config in hand is exactly
// what this test checks, directly, with no skip.
//
// The temp config also sets force_command.shell (see below), which is a
// SEPARATE host dependence from the ownership gate above: without it, the
// default and interactive routes' shell would come from THIS RUNNER's own
// /etc/passwd entry via ResolveEntryShell, not from anything this test
// controls, and would fail confusingly on a runner whose shell cannot run
// "-c COMMAND".
func TestForcedCommandRoutesExec(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "logsh.yaml")
	// force_command.shell pins the interactive/default routes' shell. Per
	// ResolveEntryShell (internal/logshell/dispatch.go), a non-empty
	// ForceCommand.Shell is consulted FIRST and the passwd branch -- the only
	// place ResolveEntryShell touches its passwdPath argument -- is skipped
	// entirely, so this value
	// never depends on logshell.PasswdPath. Without this override, three of the
	// four subtests below would silently depend on the TEST RUNNER's own
	// /etc/passwd shell entry instead, and fail confusingly (as unrelated-
	// looking routing failures) on any runner whose shell does not accept
	// "-c COMMAND", such as /sbin/nologin or /bin/false. Validate requires the
	// override be one of the shells map's values, hence both keys below.
	cfg := "record_users: []\n" +
		"shells:\n" +
		"  sh: /bin/sh\n" +
		"force_command:\n" +
		"  shell: /bin/sh\n" +
		"  routes:\n" +
		"    internal-sftp:\n" +
		"      exec: [/bin/echo, SFTP-ROUTE]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		original   string
		wantOut    string
		wantAbsent string
		wantCode   int
	}{
		{
			name:     "default route runs the command through the shell",
			original: "echo hello", wantOut: "hello", wantCode: 0,
		},
		{
			// The CONFIG's argv wins; the client's arguments are discarded.
			name:     "exec route ignores the client's arguments",
			original: "internal-sftp -l DEBUG3", wantOut: "SFTP-ROUTE", wantAbsent: "DEBUG3", wantCode: 0,
		},
		{
			// The security property: field 0 is "internal-sftp;", not
			// "internal-sftp", so this must NOT match the route. It falls to the
			// default route and the shell runs the whole string -- which is what
			// a host with no ForceCommand would have done.
			name:     "a metacharacter defeats matching rather than exploiting it",
			original: "internal-sftp; echo FELL-THROUGH",
			wantOut:  "FELL-THROUGH", wantAbsent: "SFTP-ROUTE", wantCode: 0,
		},
		{
			name:     "exit status passes through",
			original: "exit 42", wantCode: 42,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestForcedCommandRoutesHelperProcess$")
			cmd.Env = append(os.Environ(),
				"LOGSH_WANT_FORCECOMMAND_HELPER=1",
				"LOGSH_FORCECOMMAND_HELPER_CONFIG="+cfgPath,
				"SSH_ORIGINAL_COMMAND="+tt.original,
				"SSH_USER_AUTH=",
			)
			out, err := cmd.CombinedOutput()

			code := 0
			if ee, ok := errors.AsType[*exec.ExitError](err); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatalf("run: %v\n%s", err, out)
			}
			if code != tt.wantCode {
				t.Errorf("exit = %d, want %d (output: %s)", code, tt.wantCode, out)
			}
			if tt.wantOut != "" && !strings.Contains(string(out), tt.wantOut) {
				t.Errorf("output %q does not contain %q", out, tt.wantOut)
			}
			if tt.wantAbsent != "" && strings.Contains(string(out), tt.wantAbsent) {
				t.Errorf("output %q must not contain %q", out, tt.wantAbsent)
			}
		})
	}
}

// TestForcedCommandRoutesHelperProcess is not a real test. Run under a normal
// `go test`, it checks LOGSH_WANT_FORCECOMMAND_HELPER and returns immediately,
// so it contributes nothing and shows as a trivial pass. It only does anything
// when spawned as a subprocess by TestForcedCommandRoutesExec, which sets that
// variable -- because runForceCommand's unrecorded routes end in an execve that
// must replace a disposable process, not the test binary running the actual
// assertions.
func TestForcedCommandRoutesHelperProcess(t *testing.T) {
	if os.Getenv("LOGSH_WANT_FORCECOMMAND_HELPER") != "1" {
		return
	}
	// LoadUnchecked, not Load: this is a temp file the test process itself
	// wrote, so it is owned by the test's own uid, not root, and Load's
	// ownership gate would refuse it regardless of content. That gate belongs
	// on main's production path, not here -- see runForceCommand's doc comment.
	cfg, err := logshell.LoadUnchecked(os.Getenv("LOGSH_FORCECOMMAND_HELPER_CONFIG"))
	if err != nil {
		t.Fatalf("test helper: LoadUnchecked: %v", err)
	}
	// Only returns on failure; on success runForceCommand's own passthrough has
	// already replaced this process and nothing below runs.
	os.Exit(runForceCommand(cfg, ""))
}

// forgedAuthFile writes an auth-info file holding a self-signed certificate.
func forgedAuthFile(t *testing.T, keyID string, extensions map[string]string) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: signer.PublicKey(), CertType: ssh.UserCert, KeyId: keyID,
		// x/crypto >= 0.59 refuses to sign a certificate with no principals.
		ValidPrincipals: []string{"alice"},
		ValidBefore:     2000000000, Extensions: extensions,
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "auth")
	raw := "publickey " + cert.Type() + " " + base64.StdEncoding.EncodeToString(cert.Marshal()) + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// captureStderr runs f and returns what it wrote to os.Stderr, where Alertf
// mirrors every alert (Alertf has no test hook).
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	f()
	os.Stderr = old
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// TestPolicyInfoFromEnvForgedCertDoesNotAttribute: the credential restricts but
// never attributes, and expiry policy stays visible.
func TestPolicyInfoFromEnvForgedCertDoesNotAttribute(t *testing.T) {
	t.Setenv("SSH_USER_AUTH", forgedAuthFile(t, "alice@CORP",
		map[string]string{logshell.TerminateOnCertExpiryExtension: ""}))
	t.Setenv("SSH_CONNECTION", "1.2.3.4 5 6.7.8.9 22")
	t.Setenv("SSH_ORIGINAL_COMMAND", "evil")

	info := policyInfoFromEnv()
	if !info.PolicyOnly || info.Auth.KeyID != "alice@CORP" {
		t.Fatalf("info = %+v, want PolicyOnly with the cert", info)
	}
	if info.SSHClient != "" || info.SSHCommand != "" {
		t.Errorf("must not read SSH_CONNECTION/SSH_ORIGINAL_COMMAND: %+v", info)
	}
	meta := logshell.SessionMeta{SubmitUser: "bob"}
	meta.ApplyAuthInfo(info, nil)
	if meta.SubmitUser != "bob" || !reflect.DeepEqual(meta.Info, logshell.SessionInfo{}) {
		t.Errorf("attributed a policy-only session: %q %+v", meta.SubmitUser, meta.Info)
	}
	dl, err := info.Auth.CertificateDeadline(time.Unix(1900000000, 0))
	if err != nil || dl.IsZero() {
		t.Errorf("deadline = %v, %v; want expiry policy visible", dl, err)
	}
}

// TestPolicyInfoFromEnvRaisesNoAlerts: unset, unreadable, plain key and
// no-credential files return a zero value and write nothing (Alertf mirrors to
// stderr, which is what is captured).
func TestPolicyInfoFromEnvRaisesNoAlerts(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("publickey ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"unset": "", "unreadable": filepath.Join(dir, "missing"), "plainkey": plain, "nocred": pw} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SSH_USER_AUTH", p)
			var info logshell.SessionInfo
			out := captureStderr(t, func() { info = policyInfoFromEnv() })
			if out != "" {
				t.Errorf("alerted: %q", out)
			}
			if info.SSHClient != "" || info.SSHCommand != "" {
				t.Errorf("info = %+v", info)
			}
			if info.Auth.Certificate == nil && info.Auth.KeyID != "" {
				t.Errorf("info = %+v", info)
			}
		})
	}
}
