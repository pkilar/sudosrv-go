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

// untrustedSpools are the spools in which another account could replace or
// remove a journal, each with what has to be said about it.
var untrustedSpools = map[string]struct {
	spool func(t *testing.T) string
	why   string
}{
	"anybody may write it": {func(t *testing.T) string { return spoolOfMode(t, 0o777) }, "no sticky bit"},
	"a group may write it": {func(t *testing.T) string { return spoolOfMode(t, 0o770) }, "no sticky bit"},
	"others may write it":  {func(t *testing.T) string { return spoolOfMode(t, 0o702) }, "no sticky bit"},
	"reached through a link": {func(t *testing.T) string {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(spoolOfMode(t, 0o777), link); err != nil {
			t.Fatal(err)
		}
		return link
	}, "no sticky bit"},
	"another account owns it": {func(t *testing.T) string {
		dir := spoolOfMode(t, 0o700)
		beSomebodyElse(t)
		return dir
	}, "is owned by uid"},
}

// A session is not journalled where another account could change the journal,
// nor recorded some other way instead: it is a recording failure, which names
// the spool and what is wrong with it.
func TestSessionIsNotJournalledIntoAnUntrustedSpool(t *testing.T) {
	for name, tc := range untrustedSpools {
		for _, mode := range []string{"pty", "pipes"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := tc.spool(t)
				srv := newMockServer(t)
				cfg := testConfig(srv.addr)
				cfg.Server.JournalDirectory = dir
				marker := filepath.Join(t.TempDir(), "ran")

				outcome, _, err := runFailing(t, cfg, mode, ": > "+marker)

				if !errors.Is(err, ErrRecordingUnavailable) {
					t.Fatalf("err = %v (outcome %+v), want ErrRecordingUnavailable", err, outcome)
				}
				for _, want := range []string{dir, tc.why} {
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
				if _, _, _, _, accept := srv.snapshot(); accept != nil {
					t.Error("the session was streamed to the server instead")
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
