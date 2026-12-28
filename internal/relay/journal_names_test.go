// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
)

func writeContent(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func requireContent(t *testing.T, path string, want []byte) {
	t.Helper()
	if got := readBytes(t, path); string(got) != string(want) {
		t.Errorf("%s holds %q, want %q", filepath.Base(path), got, want)
	}
}

// otherSession is a journal's worth of bytes that differs from sessionToSend.
func otherSession(t *testing.T) []byte {
	t.Helper()
	return frameBytes(t, ioAccept(), secTtyout("another copy"), exitMsg())
}

func sessionToSend(t *testing.T) (parkedJournal, []byte) {
	t.Helper()
	j := newParkedJournal(t, ioAccept(), secTtyout("first copy"), exitMsg())
	return j, readBytes(t, j.path)
}

func checkRefusesTakenName(t *testing.T, rename func(oldPath, newPath string) error) {
	t.Helper()
	targets := map[string]func(t *testing.T, path string){
		"a file": func(t *testing.T, path string) { writeContent(t, path, "older") },
		"a symlink to nothing": func(t *testing.T, path string) {
			if err := os.Symlink("nowhere", path); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		},
		"an empty directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		},
	}
	for name, occupy := range targets {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			oldPath, newPath := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")
			writeContent(t, oldPath, "newer")
			occupy(t, newPath)
			before, err := os.Lstat(newPath)
			if err != nil {
				t.Fatalf("lstat: %v", err)
			}

			if err := rename(oldPath, newPath); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("rename onto %s = %v, want an error matching fs.ErrExist", name, err)
			}
			requireContent(t, oldPath, []byte("newer"))
			after, err := os.Lstat(newPath)
			if err != nil || !os.SameFile(before, after) {
				t.Errorf("target was replaced (lstat error %v)", err)
			}
		})
	}
	t.Run("a free name", func(t *testing.T) {
		dir := t.TempDir()
		oldPath, newPath := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")
		writeContent(t, oldPath, "newer")
		if err := rename(oldPath, newPath); err != nil {
			t.Fatalf("rename: %v", err)
		}
		requireGone(t, oldPath)
		requireContent(t, newPath, []byte("newer"))
	})
	t.Run("no source", func(t *testing.T) {
		dir := t.TempDir()
		err := rename(filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("rename of nothing = %v, want fs.ErrNotExist", err)
		}
	})
}

func TestRenameNeverReplacesAFile(t *testing.T) {
	checkRefusesTakenName(t, renameNoReplace)
}

func TestLinkFallbackNeverReplacesAFile(t *testing.T) {
	checkRefusesTakenName(t, linkNoReplace)
}

// A crash between the fallback's link and unlink leaves both names on one file.
func TestRenameCompletesAnInterruptedRename(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "a.log"), filepath.Join(dir, "a.log"+RejectedSuffix)
	writeContent(t, oldPath, "the only copy")
	if err := os.Link(oldPath, newPath); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := renameNoReplace(oldPath, newPath); err != nil {
		t.Fatalf("rename: %v", err)
	}
	requireGone(t, oldPath)
	requireContent(t, newPath, []byte("the only copy"))

	// Its own name is not another one: nothing is removed.
	if err := renameNoReplace(newPath, newPath); !errors.Is(err, fs.ErrExist) {
		t.Errorf("rename onto itself = %v, want fs.ErrExist", err)
	}
	requireContent(t, newPath, []byte("the only copy"))
}

func TestParkingKeepsWhatIsAlreadyParked(t *testing.T) {
	for _, suffix := range []string{RejectedSuffix, IncompleteSuffix, FailedSuffix, DeliveredSuffix} {
		for _, from := range []string{"", FlushingSuffix} {
			t.Run(suffix+" from .log"+from, func(t *testing.T) {
				j, data := sessionToSend(t)
				writeContent(t, j.path+suffix, "parked first")
				second := numberedName(j.path+suffix, 2)
				writeContent(t, second, "parked second")
				if err := os.Rename(j.path, j.path+from); err != nil {
					t.Fatalf("rename: %v", err)
				}

				deadLetter(j.path+from, suffix, "test")

				requireGone(t, j.path, j.path+FlushingSuffix)
				requireContent(t, j.path+suffix, []byte("parked first"))
				requireContent(t, second, []byte("parked second"))
				requireContent(t, numberedName(j.path+suffix, 3), data)
			})
		}
	}
}

// A journal parked under a numbered name is counted, and is not delivered.
func TestNumberedParkedJournalIsCountedAndLeftAlone(t *testing.T) {
	j, data := sessionToSend(t)
	writeContent(t, j.path+RejectedSuffix, "parked first")
	deadLetter(j.path, RejectedSuffix, "test")
	numbered := numberedName(j.path+RejectedSuffix, 2)
	requireContent(t, numbered, data)

	before := CurrentJournalCounts()
	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: j.dir})
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("orphan recovery would deliver %v", files)
	}
	// Both were noted: the numbered one when it was parked, the other now.
	if got := CurrentJournalCounts().Rejected - before.Rejected; got != 1 {
		t.Errorf("rejected count rose by %d at the scan, want 1", got)
	}
	requireContent(t, numbered, data)
}

// Both names of one session's journal can be taken at startup: neither file may
// be lost, and both are delivered.
func TestScanKeepsBothOfTwoJournalsWithOneName(t *testing.T) {
	j, data := sessionToSend(t)
	writeContent(t, j.path+FlushingSuffix, string(otherSession(t)))

	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: j.dir})
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	second := numberedName(j.path, 2)
	slices.Sort(files)
	want := []string{second, j.path}
	slices.Sort(want)
	if !slices.Equal(files, want) {
		t.Fatalf("to be delivered: %v, want %v", files, want)
	}
	requireContent(t, j.path, data)
	requireContent(t, second, otherSession(t))

	addr, received := committingUpstream(t)
	cfg := durabilityConfig(addr)
	cfg.RelayCacheDirectory = j.dir
	for _, f := range files {
		if err := FlushOrphanedFile(t.Context(), f, cfg); err != nil {
			t.Fatalf("flush %s: %v", f, err)
		}
		received()
	}
	requireGone(t, j.path, second, j.path+FlushingSuffix)
}

func TestOrphanFlushLeavesTheFileAtTheFlushingName(t *testing.T) {
	cases := map[string]bool{"delivered": true, "upstream unreachable": false}
	for name, reachable := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := sessionToSend(t)
			writeContent(t, j.path+FlushingSuffix, "not to be touched")
			cfg := unreachableConfig(t)
			var received func() []byte
			if reachable {
				var addr string
				addr, received = committingUpstream(t)
				cfg = durabilityConfig(addr)
			}
			cfg.RelayCacheDirectory = j.dir

			err := FlushOrphanedFile(t.Context(), j.path, cfg)
			requireContent(t, j.path+FlushingSuffix, []byte("not to be touched"))
			if !reachable {
				if err == nil {
					t.Fatal("flush to nothing succeeded")
				}
				requireContent(t, j.path, data)
				return
			}
			if err != nil {
				t.Fatalf("flush: %v", err)
			}
			received()
			requireGone(t, j.path)
		})
	}
}

// Another file that appears under a journal's name while it is being flushed
// survives the flush giving the name back.
func TestFailedFlushKeepsBothWhenTheNameWasTaken(t *testing.T) {
	j, data := sessionToSend(t)
	ctx := context.WithValue(t.Context(), dialerKey{}, dialFunc(func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
		writeContent(t, j.path, "arrived meanwhile")
		return nil, errors.New("upstream is down")
	}))
	cfg := unreachableConfig(t)
	cfg.RelayCacheDirectory = j.dir

	if err := FlushOrphanedFile(ctx, j.path, cfg); err == nil {
		t.Fatal("flush succeeded")
	}
	requireContent(t, j.path, []byte("arrived meanwhile"))
	requireContent(t, numberedName(j.path, 2), data)
	requireGone(t, j.path+FlushingSuffix)
}

func TestClientRecordIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a"+peerSuffix)
	writeContent(t, path, "who opened it\n")

	if err := createPeerFile(path, []byte("someone else\n")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("createPeerFile over a record = %v, want fs.ErrExist", err)
	}
	requireContent(t, path, []byte("who opened it\n"))
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(left) != 1 {
		t.Errorf("%d files left, want only the record", len(left))
	}
}
