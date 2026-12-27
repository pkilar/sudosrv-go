// SPDX-License-Identifier: Apache-2.0

package logshell

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script changes login shells through usermod, which replaces the password
// file under its lock instead of rewriting it in place.
func requireUsermod(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("usermod"); err != nil {
		t.Skip("usermod not installed")
	}
}

func setShells(t *testing.T, fr *fakeRoot, users map[string]string) {
	t.Helper()
	var b strings.Builder
	uid := 1000
	for user, shell := range users {
		b.WriteString(user + ":x:" + itoa(uid) + ":" + itoa(uid) + "::/home/" + user + ":" + shell + "\n")
		uid++
	}
	if err := os.WriteFile(fr.passwd, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestShellChangeReplacesThePasswordFile(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	before, err := os.Stat(fr.passwd)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := fr.run(t, "enable", "alice", "lbash"); err != nil {
		t.Fatalf("enable: %v\n%s", err, out)
	}
	after, err := os.Stat(fr.passwd)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the password file was rewritten in place, want it replaced")
	}
	if got := after.Mode().Perm(); got != 0o644 {
		t.Errorf("password file mode = %o, want 644", got)
	}
}

func TestShellChangeFailsWhileThePasswordFileIsLocked(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	setShells(t, fr, map[string]string{"alice": "/usr/sbin/lbash"})
	// shadow's lock file holds the PID of its owner; a live one is not stale.
	if err := os.WriteFile(fr.passwd+".lock", []byte(itoa(os.Getpid())+"\x00"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := fr.run(t, "uninstall")
	if err == nil {
		t.Fatalf("uninstall succeeded with the password file locked:\n%s", out)
	}
	if got := fr.shellOf(t, "alice"); got != "/usr/sbin/lbash" {
		t.Errorf("alice shell = %q, want it unchanged", got)
	}
	if _, err := os.Lstat(filepath.Join(fr.sbin, "lbash")); err != nil {
		t.Errorf("the shell an account still uses was removed: %v\n%s", err, out)
	}
}

func TestUninstallRestoresAccountsOnAliasPaths(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	for name, target := range map[string]string{
		"sbin":                   "usr/sbin",
		"usr/bin":                "sbin",
		"usr/local/bin/recorded": "../../sbin/lbash",
	} {
		name = filepath.Join(fr.dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	setShells(t, fr, map[string]string{
		"merged":  "/sbin/lbash",
		"binned":  "/usr/bin/lzsh",
		"own":     "/usr/local/bin/recorded",
		"direct":  "/usr/sbin/logsh",
		"retired": "/sbin/ldash",
		"other":   "/bin/zsh",
		"elsewh":  "/opt/x/lbash",
	})

	if out, err := fr.run(t, "uninstall"); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out)
	}
	for _, user := range []string{"merged", "binned", "own", "direct", "retired"} {
		if got := fr.shellOf(t, user); got != "/bin/sh" {
			t.Errorf("%s shell = %q, want /bin/sh", user, got)
		}
	}
	for user, want := range map[string]string{"other": "/bin/zsh", "elsewh": "/opt/x/lbash"} {
		if got := fr.shellOf(t, user); got != want {
			t.Errorf("%s shell = %q, want %q untouched", user, got, want)
		}
	}
}

func TestShellListKeepsItsModeAndOtherEntries(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if err := os.Chmod(fr.shells, 0o640); err != nil {
		t.Fatal(err)
	}
	if out, err := fr.run(t, "uninstall"); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out)
	}
	if got, want := fr.read(t, "etc/shells"), "/bin/sh\n/bin/bash\n"; got != want {
		t.Errorf("shells = %q, want %q", got, want)
	}
	info, err := os.Stat(fr.shells)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Errorf("shells mode = %o, want 640", got)
	}
}

// stub puts a fake command in front of PATH; it fails when its arguments match
// the shell pattern and otherwise runs the real one.
func stub(t *testing.T, name, pattern string, status int) {
	t.Helper()
	real, err := exec.LookPath(name)
	if err != nil {
		t.Skip(name + " not installed")
	}
	dir := t.TempDir()
	body := "#!/bin/sh\ncase \"$*\" in " + pattern + ") exit " + itoa(status) + " ;; esac\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestUninstallRestoresTheRestWhenOneAccountFails(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	setShells(t, fr, map[string]string{"alice": "/usr/sbin/lbash", "root": "/usr/sbin/lzsh", "bob": "/usr/sbin/lsh"})
	stub(t, "usermod", "*\" alice\"", 6)

	out, err := fr.run(t, "uninstall")
	if err == nil || !strings.Contains(out, "could not restore: alice") {
		t.Fatalf("uninstall: err = %v, want a failure naming alice:\n%s", err, out)
	}
	for _, user := range []string{"root", "bob"} {
		if got := fr.shellOf(t, user); got != "/bin/sh" {
			t.Errorf("%s shell = %q, want /bin/sh", user, got)
		}
	}
	for _, name := range []string{"lbash", "lzsh", "lsh"} {
		if _, err := os.Lstat(filepath.Join(fr.sbin, name)); err != nil {
			t.Errorf("%s removed although an account could not be restored: %v", name, err)
		}
	}
}

func TestUninstallRemovesNothingWhenAccountsCannotBeRead(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	setShells(t, fr, map[string]string{"alice": "/usr/sbin/lbash"})
	stub(t, "awk", "*etc/passwd", 2)

	out, err := fr.run(t, "uninstall")
	if err == nil {
		t.Fatalf("uninstall succeeded without reading the accounts:\n%s", out)
	}
	if _, err := os.Lstat(filepath.Join(fr.sbin, "lbash")); err != nil {
		t.Errorf("lbash removed: %v\n%s", err, out)
	}
}

func TestShellListSurvivesAFailedRewrite(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	before := fr.read(t, "etc/shells")
	stub(t, "grep", "-vxF*", 2)

	out, err := fr.run(t, "uninstall")
	if err == nil {
		t.Fatalf("uninstall succeeded although the list could not be rewritten:\n%s", out)
	}
	if got := fr.read(t, "etc/shells"); got != before {
		t.Errorf("shells = %q, want it unchanged %q", got, before)
	}
}

func TestShellChangeWaitsForThePasswordFileLock(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	setShells(t, fr, map[string]string{"alice": "/usr/sbin/lbash"})
	lock := fr.passwd + ".lock"
	if err := os.WriteFile(lock, []byte(itoa(os.Getpid())+"\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Released by the first retry's sleep, so the test does not race a timer.
	real, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not installed")
	}
	dir := t.TempDir()
	body := "#!/bin/sh\nrm -f '" + lock + "'\nexec " + real + " 0\n"
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if out, err := fr.run(t, "uninstall"); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out)
	}
	if got := fr.shellOf(t, "alice"); got != "/bin/sh" {
		t.Errorf("alice shell = %q, want /bin/sh", got)
	}
}

func TestShellChangeFailureIsReported(t *testing.T) {
	requireUsermod(t)
	fr := newFakeRoot(t)
	if out, err := fr.run(t, "install"); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	stub(t, "usermod", "*", 6)
	for _, args := range [][]string{{"enable", "alice", "lbash"}, {"disable", "alice", "/bin/sh"}} {
		out, err := fr.run(t, args...)
		if err == nil || !strings.Contains(out, "could not change the shell of alice") {
			t.Errorf("%s: err = %v, want a reported failure:\n%s", args[0], err, out)
		}
	}
}
