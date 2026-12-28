// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// moveAsideAndLink moves dir out of the way, to where it can still be looked
// at, and puts a symlink to target in its place.
func moveAsideAndLink(dir, aside, target string) error {
	if err := os.Rename(dir, aside); err != nil {
		return err
	}
	return os.Symlink(target, dir)
}

// requireEmptyDir requires that nothing was written into dir.
func requireEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("%s holds %v, err %v; want nothing written through the symlink", dir, entries, err)
	}
}

// Somebody who can write the log tree replaces the directory of a record with a
// symlink as soon as it exists. Nothing may be written through it, wherever it
// leads, and the client is told that its reject was not stored.
func TestRejectRecordIsNotWrittenThroughASymlinkedRecordDirectory(t *testing.T) {
	targets := []struct {
		name string
		// target makes the directory the symlink leads to and returns it and
		// the text of the link.
		target func(t *testing.T, logDir, leaf string) (dir, link string)
	}{
		{"absolute, out of the log directory", func(t *testing.T, _, _ string) (string, string) {
			dir := t.TempDir()
			return dir, dir
		}},
		{"relative, out of the log directory", func(t *testing.T, _, leaf string) (string, string) {
			dir := t.TempDir()
			link, err := filepath.Rel(filepath.Dir(leaf), dir)
			if err != nil {
				t.Fatalf("Rel: %v", err)
			}
			return dir, link
		}},
		{"relative, inside the log directory", func(t *testing.T, logDir, leaf string) (string, string) {
			dir := filepath.Join(logDir, "other")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			link, err := filepath.Rel(filepath.Dir(leaf), dir)
			if err != nil {
				t.Fatalf("Rel: %v", err)
			}
			return dir, link
		}},
	}
	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			logDir := t.TempDir()
			id := uuid.NewV4()
			leaf := storage.UUIDHierarchyPath(logDir, id)
			var target string

			err := rejectOnce(t, logDir, func(h *Handler) {
				h.newRecordID = sequenceOf(id)
				onNewRecordDir(func(dir string) error {
					var link string
					target, link = tc.target(t, logDir, dir)
					return moveAsideAndLink(dir, dir+".aside", link)
				})(h)
			})

			if !errors.Is(err, errRejectNotStored) {
				t.Errorf("err = %v, want %v", err, errRejectNotStored)
			}
			requireEmptyDir(t, target)
			// The link is not the server's, so it is not the server's to remove.
			if info, err := os.Lstat(leaf); err != nil || info.Mode()&fs.ModeSymlink == 0 {
				t.Errorf("the planted link: %v, %v; want it left", info, err)
			}
		})
	}
}

// A symlink in the place of any directory above the record, planted before the
// record directory is made or just after, does not take the record out of the
// log directory.
func TestRejectRecordStaysInTheLogDirectoryPastASymlinkedParent(t *testing.T) {
	id := uuid.UUID{0: 0x11, 1: 0x22, 2: 0x33, 6: 0x40, 8: 0x80}
	for depth, level := range []string{"first level", "second level", "third level"} {
		above := func(logDir string) string {
			dir := filepath.Dir(storage.UUIDHierarchyPath(logDir, id))
			for range 2 - depth {
				dir = filepath.Dir(dir)
			}
			return dir
		}

		t.Run(level+"/planted before", func(t *testing.T) {
			logDir, outside := t.TempDir(), t.TempDir()
			parent := above(logDir)
			if err := os.MkdirAll(filepath.Dir(parent), 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := os.Symlink(outside, parent); err != nil {
				t.Fatalf("Symlink: %v", err)
			}

			err := rejectOnce(t, logDir, func(h *Handler) { h.newRecordID = sequenceOf(id) })
			if !errors.Is(err, errRejectNotStored) {
				t.Errorf("err = %v, want %v", err, errRejectNotStored)
			}
			requireEmptyDir(t, outside)
		})

		t.Run(level+"/planted after", func(t *testing.T) {
			logDir, outside := t.TempDir(), t.TempDir()
			moved := filepath.Join(outside, "moved")

			err := rejectOnce(t, logDir, func(h *Handler) {
				h.newRecordID = sequenceOf(id)
				onNewRecordDir(func(string) error {
					return moveAsideAndLink(above(logDir), moved, moved)
				})(h)
			})
			if !errors.Is(err, errRejectNotStored) {
				t.Errorf("err = %v, want %v", err, errRejectNotStored)
			}
			if got := recordReasons(t, outside); len(got) != 0 {
				t.Errorf("records outside the log directory: %v", got)
			}
		})
	}
}

// Once the record directory is open, swapping the name for a symlink does not
// redirect what is still to be written.
func TestRejectRecordDirectoryIsPinnedWhileItIsWritten(t *testing.T) {
	logDir, outside := t.TempDir(), t.TempDir()
	id := uuid.NewV4()
	leaf := storage.UUIDHierarchyPath(logDir, id)
	aside := leaf + ".aside"

	swapped := false
	err := rejectOnce(t, logDir, func(h *Handler) {
		h.newRecordID = sequenceOf(id)
		// The first sync is of the temporary file, before the rename.
		h.syncRecord = func(f *os.File) error {
			if !swapped {
				swapped = true
				if err := moveAsideAndLink(leaf, aside, outside); err != nil {
					return err
				}
			}
			return f.Sync()
		}
	})
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	requireEmptyDir(t, outside)
	if _, err := os.Stat(filepath.Join(aside, recordName)); err != nil {
		t.Errorf("record not in the directory it was begun in: %v", err)
	}
}

// Another record's directory, moved into the place of the new one before it is
// opened, keeps its record.
func TestRejectNeverReplacesARecordMovedIntoItsPlace(t *testing.T) {
	const earlier = `{"reason":"an earlier record"}`
	logDir := t.TempDir()
	id := uuid.NewV4()
	leaf := storage.UUIDHierarchyPath(logDir, id)
	other := filepath.Join(logDir, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(other, recordName), []byte(earlier), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	err := rejectOnce(t, logDir, func(h *Handler) {
		h.newRecordID = sequenceOf(id)
		onNewRecordDir(func(dir string) error {
			if err := os.Remove(dir); err != nil {
				return err
			}
			return os.Rename(other, dir)
		})(h)
	})

	if !errors.Is(err, errRejectNotStored) || !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v, want %v caused by %v", err, errRejectNotStored, fs.ErrExist)
	}
	if got := filesBelow(t, leaf); !slices.Equal(got, []string{recordName}) {
		t.Errorf("directory holds %q, want its record alone", got)
	}
	if data, err := os.ReadFile(filepath.Join(leaf, recordName)); err != nil || string(data) != earlier {
		t.Errorf("earlier record = %q, %v; want it untouched", data, err)
	}
}

// The operator's own symlinks are followed: the log directory, and a directory
// below it that stays below it.
func TestRejectRecordFollowsSymlinksThatStayWhereTheyShould(t *testing.T) {
	id := numberedID(0x112233)

	t.Run("log directory is a symlink", func(t *testing.T) {
		volume := t.TempDir()
		logDir := filepath.Join(t.TempDir(), "log")
		if err := os.Symlink(volume, logDir); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := rejectOnce(t, logDir, func(h *Handler) { h.newRecordID = sequenceOf(id) }); err != nil {
			t.Fatalf("reject: %v", err)
		}
		if got := recordReasons(t, volume); len(got) != 1 {
			t.Errorf("records = %v, want one", got)
		}
	})

	t.Run("a level leads elsewhere in the log directory", func(t *testing.T) {
		logDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(logDir, "volume"), 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		first := filepath.Dir(filepath.Dir(filepath.Dir(storage.UUIDHierarchyPath(logDir, id))))
		if err := os.Symlink("volume", first); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := rejectOnce(t, logDir, func(h *Handler) { h.newRecordID = sequenceOf(id) }); err != nil {
			t.Fatalf("reject: %v", err)
		}
		if got := recordReasons(t, filepath.Join(logDir, "volume")); len(got) != 1 {
			t.Errorf("records = %v, want one", got)
		}
	})
}

// sudo's log.json parser decodes no \u escape above 00ff, and sudoreplay
// 1.9.17p2 misreads a doubled backslash, so a reject record spells both as a
// session's log.json does.
func TestRejectRecordIsEncodedForSudosReader(t *testing.T) {
	separators := string(rune(0x2028)) + "x" + string(rune(0x2029))
	backslash := string(rune(0x5c))
	command := "/opt/a" + backslash + "b" + separators
	argument := "C:" + backslash + "dir" + backslash

	msg := rejectFor("why" + separators)
	for _, info := range msg.GetRejectMsg().InfoMsgs {
		switch info.Key {
		case "command":
			info.Value = &pb.InfoMessage_Strval{Strval: command}
		case "runargv":
			info.Value = &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"b", argument}}}
		}
	}
	logDir := t.TempDir()
	h := NewHandler(&mockConnForRuncwd{}, localRejectConfig(logDir))
	if _, err := h.processMessage(msg); err != nil {
		t.Fatalf("processMessage: %v", err)
	}

	records := recordReasons(t, logDir)
	if len(records) != 1 {
		t.Fatalf("records = %v, want one", records)
	}
	var path string
	for p, reason := range records {
		path = p
		if reason != "why"+separators {
			t.Errorf("reason = %q, want it as sent", reason)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, unread := range []string{backslash + "u2028", backslash + "u2029", backslash + backslash} {
		if bytes.Contains(data, []byte(unread)) {
			t.Errorf("record holds %s, which sudo does not read back:\n%s", unread, data)
		}
	}

	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Log("sudoreplay is not installed: the record was not listed")
		return
	}
	// sudoreplay lists directories that hold a file named log, and reads the
	// log.json beside it.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "log"), nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", logDir, "-l").CombinedOutput()
	// The list doubles a backslash in an argument itself.
	want := "COMMAND=" + command + " " + strings.ReplaceAll(argument, backslash, backslash+backslash)
	if err != nil || !strings.Contains(string(list), want) {
		t.Errorf("sudoreplay -l: %v, output %q, want %q", err, list, want)
	}
}
