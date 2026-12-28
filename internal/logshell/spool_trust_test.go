// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spool_trust_test.go
package logshell

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func spoolOfMode(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

// spoolUnder returns a private spool in a directory of the given mode.
func spoolUnder(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(spoolOfMode(t, mode), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// beSomebodyElse makes the directories of this test another account's.
func beSomebodyElse(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("what root owns is trusted by everybody")
	}
	prev := spoolCaller
	spoolCaller = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { spoolCaller = prev })
}

// otherUID is an account that is neither root nor the caller.
const otherUID = 1<<31 - 7

// ownedByAnother gives the file at path, itself and not what it links to, to
// another account.
func ownedByAnother(t *testing.T, path string) {
	t.Helper()
	theirs, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	prev := statOf
	statOf = func(info fs.FileInfo) (syscall.Stat_t, bool) {
		st, ok := prev(info)
		if os.SameFile(info, theirs) {
			st.Uid = otherUID
		}
		return st, ok
	}
	t.Cleanup(func() { statOf = prev })
}

// untrustedSpools are the spools in which another account could replace or
// remove a journal, each with what has to be said about it.
var untrustedSpools = map[string]struct {
	spool func(t *testing.T) string
	why   string
}{
	"anybody may write it": {func(t *testing.T) string { return spoolOfMode(t, 0o777) }, "no sticky bit"},
	"a group may write it": {func(t *testing.T) string { return spoolOfMode(t, 0o770) }, "no sticky bit"},
	"others may write it":  {func(t *testing.T) string { return spoolOfMode(t, 0o702) }, "no sticky bit"},
	"a directory above it is open to anybody": {func(t *testing.T) string {
		return spoolUnder(t, 0o777)
	}, "above it is writable by others"},
	"a directory above it is open to a group": {func(t *testing.T) string {
		if os.Getegid() == 0 {
			t.Skip("group root has root's trust")
		}
		return spoolUnder(t, 0o770)
	}, "above it is writable by others"},
	"a link on the way to it is in an open directory": {func(t *testing.T) string {
		open := filepath.Dir(spoolUnder(t, 0o777))
		if err := os.Symlink(spoolOfMode(t, 0o700), filepath.Join(open, "link")); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(open, "link")
	}, "above it is writable by others"},
	"a link on the way to it leads through an open directory": {func(t *testing.T) string {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(spoolUnder(t, 0o777), link); err != nil {
			t.Fatal(err)
		}
		return link
	}, "above it is writable by others"},
	"reached through a link": {func(t *testing.T) string {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(spoolOfMode(t, 0o777), link); err != nil {
			t.Fatal(err)
		}
		return link
	}, "no sticky bit"},
	// Whoever owns a directory above can rename what is in it, however tight
	// its mode is.
	"another account owns the directory above it": {func(t *testing.T) string {
		dir := spoolUnder(t, 0o700)
		ownedByAnother(t, filepath.Dir(dir))
		return dir
	}, "above it is owned by uid"},
	"another account owns a directory further above it": {func(t *testing.T) string {
		dir := spoolUnder(t, 0o700)
		ownedByAnother(t, filepath.Dir(filepath.Dir(dir)))
		return dir
	}, "above it is owned by uid"},
	"another account owns the directory above a sticky one": {func(t *testing.T) string {
		dir := spoolUnder(t, os.ModeSticky|0o777)
		ownedByAnother(t, filepath.Dir(dir))
		return dir
	}, "above it is owned by uid"},
	"another account owns a link to it": {func(t *testing.T) string {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(spoolOfMode(t, 0o700), link); err != nil {
			t.Fatal(err)
		}
		ownedByAnother(t, link)
		return link
	}, "a link that another account owns"},
	"another account owns a link part of the way": {func(t *testing.T) string {
		dir := spoolUnder(t, 0o700)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(filepath.Dir(dir), link); err != nil {
			t.Fatal(err)
		}
		ownedByAnother(t, link)
		return filepath.Join(link, filepath.Base(dir))
	}, "a link that another account owns"},
	"another account owns it": {func(t *testing.T) string {
		dir := spoolOfMode(t, 0o700)
		beSomebodyElse(t)
		return dir
	}, "is owned by uid"},
}

// A session is not journalled where another account could change the journal.
// The server is there, so it is recorded there instead, and an alert names the
// spool and what is wrong with it.
func TestSessionWithAnUntrustedSpoolIsRecordedByTheServer(t *testing.T) {
	for name, tc := range untrustedSpools {
		for _, mode := range []string{"pty", "pipes"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := tc.spool(t)
				srv := newMockServer(t)
				cfg := testConfig(srv.addr)
				cfg.Server.JournalDirectory = dir
				cfg.FailClosed = false // makes no difference while the server can take it
				alerts := captureAlerts(t, nil)
				marker := filepath.Join(t.TempDir(), "ran")

				if outcome, _, err := runFailing(t, cfg, mode, ": > "+marker); err != nil {
					t.Fatalf("run: %v (outcome %+v)", err, outcome)
				}
				if _, err := os.Stat(marker); err != nil {
					t.Errorf("the shell did not run: %v", err)
				}
				if left := journalFiles(t, dir); len(left) != 0 {
					t.Errorf("made in the spool: %q", left)
				}
				if _, _, _, _, accept := srv.snapshot(); accept == nil {
					t.Error("the session was not recorded by the server")
				}
				said := strings.Join(alerts.all(), "\n")
				for _, want := range []string{"spool is refused", dir, tc.why} {
					if !strings.Contains(said, want) {
						t.Errorf("alerts = %q, want them to say %q", said, want)
					}
				}
			})
		}
	}
}

// With neither the spool nor a server it is a recording failure, which
// fail_closed decides, and which names both.
func TestSessionWithAnUntrustedSpoolAndNoServerIsNotRecorded(t *testing.T) {
	for name, tc := range untrustedSpools {
		for _, mode := range []string{"pty", "pipes"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := tc.spool(t)
				cfg := testConfig(unreachableServer)
				cfg.Server.JournalDirectory = dir
				marker := filepath.Join(t.TempDir(), "ran")

				outcome, _, err := runFailing(t, cfg, mode, ": > "+marker)

				if !errors.Is(err, ErrRecordingUnavailable) {
					t.Fatalf("err = %v (outcome %+v), want ErrRecordingUnavailable", err, outcome)
				}
				for _, want := range []string{dir, tc.why, "no log server reachable"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("err = %q, want it to say %q", err, want)
					}
				}
				if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the shell ran: %v", err)
				}
				if left := journalFiles(t, dir); len(left) != 0 {
					t.Errorf("made in the spool: %q", left)
				}
			})
		}
	}
}

// The spools logsh is deployed with are still journalled into.
func TestSessionIsJournalledIntoATrustedSpool(t *testing.T) {
	for name, mode := range map[string]os.FileMode{
		"private":                           0o700,
		"readable by others":                0o755,
		"shared, sticky":                    os.ModeSticky | 0o777,
		"shared, sticky, writable unlisted": os.ModeSticky | 0o733,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig("127.0.0.1:1")
			cfg.Server.JournalDirectory = spoolOfMode(t, mode)
			sink, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
			if err != nil {
				t.Fatalf("newJournalSink: %v", err)
			}
			if err := sink.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("not there yet", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "spool")
		if err := CheckSpoolTrust(dir); err != nil {
			t.Errorf("CheckSpoolTrust: %v", err)
		}
		cfg := testConfig("127.0.0.1:1")
		sink, err := newJournalSink(dir, cfg)
		if err != nil {
			t.Fatalf("newJournalSink: %v", err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

// A sticky directory above, a link made by a trusted account and a way back up
// are all as good as the directories they lead through.
func TestSpoolReachedSafelyIsTrusted(t *testing.T) {
	under := spoolUnder(t, os.ModeSticky|0o777)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(under, link); err != nil {
		t.Fatal(err)
	}
	relative := filepath.Join(filepath.Dir(link), "relative")
	up, err := filepath.Rel(filepath.Dir(relative), under)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(up, relative); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{under, link, relative} {
		if err := CheckSpoolTrust(dir); err != nil {
			t.Errorf("CheckSpoolTrust(%s): %v", dir, err)
		}
	}
}

// The same files, where the account that owns them is one to be trusted.
func TestSpoolIsTrustedWhoeverOfRootAndTheCallerOwnsTheWay(t *testing.T) {
	dir := spoolUnder(t, 0o700)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	prev := statOf
	t.Cleanup(func() { statOf = prev })
	for name, uid := range map[string]uint32{"root": 0, "the caller": uint32(os.Geteuid())} {
		statOf = func(info fs.FileInfo) (syscall.Stat_t, bool) {
			st, ok := prev(info)
			st.Uid = uid
			return st, ok
		}
		if err := CheckSpoolTrust(link); err != nil {
			t.Errorf("owned by %s: %v", name, err)
		}
	}
}

func TestOnlyAnUnmappedOwnerIsOutsideTheNamespace(t *testing.T) {
	// The tests run where nobody's uid is one of the accounts.
	for _, uid := range []uint32{uint32(os.Getuid()), 65534} {
		if outsideNamespace(uid) {
			t.Errorf("uid %d is taken to be no account of this host", uid)
		}
	}
}

// A spool that cannot be used, as opposed to one that cannot be trusted, still
// leaves the server.
func TestSpoolThatCannotBeUsedStillLeavesTheServer(t *testing.T) {
	notADirectory := filepath.Join(t.TempDir(), "file")
	writeFileMode(t, notADirectory, "", 0o600)
	unwritable := spoolOfMode(t, 0o500)
	for name, dir := range map[string]string{"not a directory": notADirectory, "unwritable": unwritable} {
		t.Run(name, func(t *testing.T) {
			if name == "unwritable" && syscall.Access(dir, 2) == nil {
				t.Skip("this account writes what it may not")
			}
			srv := newMockServer(t)
			cfg := testConfig(srv.addr)
			cfg.Server.JournalDirectory = dir
			sink, err := OpenSink(t.Context(), cfg)
			if err != nil {
				t.Fatalf("OpenSink: %v", err)
			}
			if b, ok := sink.(*bufferedSink); !ok {
				t.Fatalf("OpenSink = %T, want a buffered sink", sink)
			} else if _, ok := b.inner.(*streamSink); !ok {
				t.Errorf("recording into %T, want the server", b.inner)
			}
			if err := sink.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
