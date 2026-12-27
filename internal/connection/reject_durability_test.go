// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"

	"sudosrv/internal/storage"

	"uuid"
)

// filesBelow lists, relative to dir, everything in it that is not one of the
// three levels of the UUID hierarchy: record directories and their contents.
func filesBelow(t *testing.T, dir string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == "." || d.IsDir() && len(d.Name()) == 2 {
			return nil
		}
		found = append(found, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
	return found
}

// rejectOnce stores one reject on a new handler prepared by prepare.
func rejectOnce(t *testing.T, logDir string, prepare func(*Handler)) error {
	t.Helper()
	h := NewHandler(&mockConnForRuncwd{}, localRejectConfig(logDir))
	if prepare != nil {
		prepare(h)
	}
	_, err := h.processMessage(rejectFor("kept"))
	return err
}

// onNewRecordDir runs plant on the directory of a record as soon as it has been
// created, standing in for whatever else could happen to it then.
func onNewRecordDir(plant func(dir string) error) func(*Handler) {
	return func(h *Handler) {
		h.createRecordDir = func(logDirectory string, id uuid.UUID, perm os.FileMode) (string, error) {
			dir, err := storage.CreateUUIDRecordDir(logDirectory, id, perm)
			if err != nil {
				return "", err
			}
			return dir, plant(dir)
		}
	}
}

// TestRejectRecordIsSyncedBeforeItIsReportedStored pins what is synced and in
// which order: the file while it still has its temporary name, then its
// directory and every directory above it up to the log directory.
func TestRejectRecordIsSyncedBeforeItIsReportedStored(t *testing.T) {
	logDir := t.TempDir()
	id := uuid.NewV4()
	leaf := storage.UUIDHierarchyPath(logDir, id)

	var synced []string
	err := rejectOnce(t, logDir, func(h *Handler) {
		h.newRecordID = sequenceOf(id)
		h.syncRecord = func(f *os.File) error {
			// Whether the record already has its final name.
			state := " before rename"
			if _, err := os.Lstat(filepath.Join(leaf, recordName)); err == nil {
				state = " after rename"
			}
			synced = append(synced, filepath.Base(f.Name())+state)
			return f.Sync()
		}
	})
	if err != nil {
		t.Fatalf("reject: %v", err)
	}

	want := []string{recordTempName + " before rename"}
	for d := leaf; ; d = filepath.Dir(d) {
		want = append(want, filepath.Base(d)+" after rename")
		if d == logDir {
			break
		}
	}
	if !slices.Equal(synced, want) {
		t.Errorf("synced %q, want %q", synced, want)
	}
	if got := filesBelow(t, logDir); len(got) != 2 || filepath.Base(got[1]) != recordName {
		t.Errorf("stored %q, want a record directory holding %s alone", got, recordName)
	}
}

// TestRejectSyncFailureIsReported fails each sync in turn. None may be taken
// for success. Before the record has its name nothing of it is left; after
// that it is whole and is kept.
func TestRejectSyncFailureIsReported(t *testing.T) {
	// The file, its directory, the three levels above and the log directory.
	const syncs = 5
	injected := errors.New("injected fsync failure")
	for failing := range syncs {
		t.Run("sync "+strconv.Itoa(failing), func(t *testing.T) {
			logDir := t.TempDir()
			calls := 0
			err := rejectOnce(t, logDir, func(h *Handler) {
				h.syncRecord = func(f *os.File) error {
					if calls++; calls == failing+1 {
						return injected
					}
					return f.Sync()
				}
			})
			if !errors.Is(err, errRejectNotStored) || !errors.Is(err, injected) {
				t.Fatalf("err = %v, want %v caused by the sync", err, errRejectNotStored)
			}

			if failing == 0 {
				if got := filesBelow(t, logDir); len(got) != 0 {
					t.Errorf("left behind: %q", got)
				}
				return
			}
			if got := recordReasons(t, logDir); len(got) != 1 {
				t.Errorf("records = %v, want the whole record kept", got)
			}
		})
	}
}

// TestPartialRejectRecordIsRemoved makes the write stop part way, as a full
// disk does.
func TestPartialRejectRecordIsRemoved(t *testing.T) {
	// A file size limit covers the whole process, so it is set in a child.
	const inChild = "SUDOSRV_TEST_PARTIAL_REJECT"
	if os.Getenv(inChild) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), inChild+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
			t.Fatalf("child process: %v\n%s", err, out)
		}
		return
	}

	logDir := t.TempDir()
	var previous syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &previous); err != nil {
		t.Fatalf("Getrlimit: %v", err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })

	limit := previous
	limit.Cur = 10
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatalf("Setrlimit: %v", err)
	}
	err := rejectOnce(t, logDir, nil)
	if restoreErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &previous); restoreErr != nil {
		t.Fatalf("restoring RLIMIT_FSIZE: %v", restoreErr)
	}

	if !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("err = %v, want one caused by EFBIG", err)
	}
	if got := filesBelow(t, logDir); len(got) != 0 {
		t.Errorf("left behind: %q", got)
	}
}

// TestRejectFailureRemovesOnlyWhatItCreated breaks the record directory at each
// step before the record has its name. What the server created is removed;
// what it did not create stays, contents and all.
func TestRejectFailureRemovesOnlyWhatItCreated(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	foreignFile := func(dir string) error {
		return os.WriteFile(filepath.Join(dir, recordTempName), []byte("keep me"), 0o600)
	}
	tests := []struct {
		name  string
		plant func(dir string) error
		// left is what stays in the record directory; nil means the directory
		// goes too.
		left []string
		// keeps is a file in that directory that must hold what was planted.
		keeps    string
		needUser bool
		cause    error
	}{
		{name: "temporary name taken by a file", plant: foreignFile, left: []string{recordTempName}, keeps: recordTempName, cause: fs.ErrExist},
		{
			name:  "temporary name taken by a symlink",
			plant: func(dir string) error { return os.Symlink(outside, filepath.Join(dir, recordTempName)) },
			left:  []string{recordTempName},
			cause: fs.ErrExist,
		},
		{
			name:  "record name cannot be renamed onto",
			plant: func(dir string) error { return os.Mkdir(filepath.Join(dir, recordName), 0o700) },
			left:  []string{recordName},
			// rename(2) answers either, by what it looks at first.
			cause: fs.ErrExist,
		},
		{name: "directory cannot be opened", plant: func(dir string) error { return os.Chmod(dir, 0) }, needUser: true, cause: fs.ErrPermission},
		{name: "file cannot be created", plant: func(dir string) error { return os.Chmod(dir, 0o500) }, needUser: true, cause: fs.ErrPermission},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needUser && os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions")
			}
			logDir := t.TempDir()
			id := uuid.NewV4()
			leaf := storage.UUIDHierarchyPath(logDir, id)

			err := rejectOnce(t, logDir, func(h *Handler) {
				h.newRecordID = sequenceOf(id)
				onNewRecordDir(tc.plant)(h)
			})
			if !errors.Is(err, errRejectNotStored) || !errors.Is(err, tc.cause) {
				t.Fatalf("err = %v, want %v caused by %v", err, errRejectNotStored, tc.cause)
			}

			entries, err := os.ReadDir(leaf)
			if tc.left == nil {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("record directory stayed: %v, err %v", entries, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			if !slices.Equal(names, tc.left) {
				t.Errorf("record directory holds %q, want %q", names, tc.left)
			}
			if data, err := os.ReadFile(outside); err != nil || string(data) != "keep me" {
				t.Errorf("file outside the log directory = %q, %v; want it untouched", data, err)
			}
			if tc.keeps != "" {
				if data, err := os.ReadFile(filepath.Join(leaf, tc.keeps)); err != nil || string(data) != "keep me" {
					t.Errorf("foreign file = %q, %v; want it untouched", data, err)
				}
			}
		})
	}
}

// TestRejectRecordIsNotFiledInsideAnOlderSession covers a log directory written
// by a version whose layout ended one level higher: expiring the old session by
// removing its directory must not take the reject record with it.
func TestRejectRecordIsNotFiledInsideAnOlderSession(t *testing.T) {
	for _, marker := range []string{"log", "uuid", "log.json"} {
		t.Run(marker, func(t *testing.T) {
			logDir := t.TempDir()
			// Two IDs filed under the same three levels.
			taken, free := numberedID(1), numberedID(1)
			free[15] = 1
			older := filepath.Dir(storage.UUIDHierarchyPath(logDir, taken))
			// The place a record moves to is already taken for the first ID.
			occupied := filepath.Join(filepath.Dir(older), taken.String())
			for _, dir := range []string{older, occupied} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatalf("MkdirAll: %v", err)
				}
			}
			content := []byte("{\"reason\": \"old\"}")
			if err := os.WriteFile(filepath.Join(older, marker), content, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			if err := rejectOnce(t, logDir, func(h *Handler) { h.newRecordID = sequenceOf(taken, free) }); err != nil {
				t.Fatalf("reject: %v", err)
			}

			record := filepath.Join(filepath.Dir(older), free.String(), recordName)
			if _, err := os.Stat(record); err != nil {
				t.Errorf("record not at %s: %v", record, err)
			}
			entries, err := os.ReadDir(older)
			if err != nil || len(entries) != 1 {
				t.Errorf("older session holds %v, err %v; want its one file", entries, err)
			}
			if data, err := os.ReadFile(filepath.Join(older, marker)); err != nil || !bytes.Equal(data, content) {
				t.Errorf("older session file = %q, %v; want it untouched", data, err)
			}
		})
	}
}
