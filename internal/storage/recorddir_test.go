// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"uuid"
)

func TestCreateUUIDRecordDirIsExclusive(t *testing.T) {
	logDir := t.TempDir()
	id := uuid.NewV4()

	dir, err := CreateUUIDRecordDir(logDir, id, 0o700)
	if err != nil {
		t.Fatalf("CreateUUIDRecordDir: %v", err)
	}
	if want := UUIDHierarchyPath(logDir, id); dir != want {
		t.Errorf("dir = %s, want %s", dir, want)
	}
	if _, err := CreateUUIDRecordDir(logDir, id, 0o700); !errors.Is(err, fs.ErrExist) {
		t.Errorf("second creation: err = %v, want %v", err, fs.ErrExist)
	}
}

// A directory holding any of a session's marker files is a session of the old
// layout, and nothing new goes inside it.
func TestCreateUUIDRecordDirStaysOutOfOlderSessions(t *testing.T) {
	for _, marker := range []string{fileUUID, fileLog, fileLogJSON} {
		t.Run(marker, func(t *testing.T) {
			logDir := t.TempDir()
			id := uuid.NewV4()
			older := filepath.Dir(UUIDHierarchyPath(logDir, id))
			if err := os.MkdirAll(older, 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := os.WriteFile(filepath.Join(older, marker), []byte("old"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			dir, err := CreateUUIDRecordDir(logDir, id, 0o700)
			if err != nil {
				t.Fatalf("CreateUUIDRecordDir: %v", err)
			}
			if want := filepath.Join(filepath.Dir(older), id.String()); dir != want {
				t.Errorf("dir = %s, want %s", dir, want)
			}
			// The place it moved to is created exclusively too.
			if _, err := CreateUUIDRecordDir(logDir, id, 0o700); !errors.Is(err, fs.ErrExist) {
				t.Errorf("second creation: err = %v, want %v", err, fs.ErrExist)
			}
		})
	}
}
