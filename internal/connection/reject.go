// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/reject.go
package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"sudosrv/internal/storage"
)

// errRejectNotStored marks a reject record that could not be made durable. Its
// text is what sudo_logsrvd sends the client for the same failure
// (logsrvd/logsrvd_local.c:308).
var errRejectNotStored = errors.New("error logging reject event")

// errAlertNotStored is the same for an alert the relay could not journal, with
// sudo_logsrvd's text (logsrvd/logsrvd_local.c:659).
var errAlertNotStored = errors.New("error logging alert event")

// recordDirAttempts bounds the search for an unused record directory.
const recordDirAttempts = 16

// The record is written under recordTempName and renamed to recordName once it
// is all on disk, so that recordName never holds part of a record.
const (
	recordName     = "log.json"
	recordTempName = recordName + ".tmp"
)

// storeRejectRecord writes data as log.json in a new directory of its own under
// the log directory and returns that file's path. It never writes into a
// directory that already exists, because that directory may hold another audit
// record. The file and every directory entry leading to it from the log
// directory are fsynced before it returns.
//
// On failure it removes what it created of the record: the temporary file and
// the new directory. A record already renamed into place is whole and stays,
// though the error says it may not survive a crash.
func (h *Handler) storeRejectRecord(data []byte) (path string, retErr error) {
	cfg := &h.config.LocalStorage
	dir, err := h.newRejectDir()
	if err != nil {
		return "", err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeIfEmpty(dir))
		}
	}()

	// Everything inside the new directory is resolved against its descriptor,
	// so a symlink cannot redirect the write.
	root, err := storage.OpenRecordDir(cfg.LogDirectory, dir)
	if err != nil {
		return "", fmt.Errorf("could not open record directory %s: %w", dir, err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("could not close record directory %s: %w", dir, err))
		}
	}()

	path = filepath.Join(dir, recordName)
	f, err := root.OpenFile(recordTempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(cfg.EffectiveFileMode()))
	if err != nil {
		return "", fmt.Errorf("could not create %s: %w", path, err)
	}
	renamed := false
	defer func() {
		// Deferred after root.Close, so it runs while root is still open.
		if retErr != nil && !renamed {
			if err := root.Remove(recordTempName); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("could not remove partial record: %w", err))
			}
		}
	}()

	_, err = f.Write(data)
	if err == nil {
		err = h.syncRecord(f)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return "", fmt.Errorf("could not write %s: %w", path, err)
	}
	// The directory may not be the one made above: another can have been moved
	// into its place before it was opened. Its record must not be replaced.
	if _, err := root.Lstat(recordName); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = fs.ErrExist
		}
		return "", fmt.Errorf("could not move record into place at %s: %w", path, err)
	}
	if err := root.Rename(recordTempName, recordName); err != nil {
		return "", fmt.Errorf("could not move record into place at %s: %w", path, err)
	}
	renamed = true

	// The file's own fsync does not persist the names that lead to it.
	top := filepath.Clean(cfg.LogDirectory)
	for d := dir; ; d = filepath.Dir(d) {
		if err := h.syncDir(d); err != nil {
			return "", fmt.Errorf("could not sync directory %s: %w", d, err)
		}
		if d == top || d == filepath.Dir(d) {
			return path, nil
		}
	}
}

// newRejectDir creates a directory in the UUID hierarchy that did not exist
// before, drawing a new UUID whenever the one tried is already taken.
func (h *Handler) newRejectDir() (string, error) {
	cfg := &h.config.LocalStorage
	var err error
	for range recordDirAttempts {
		var dir string
		dir, err = h.createRecordDir(cfg.LogDirectory, h.newRecordID(), os.FileMode(cfg.EffectiveDirMode()))
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("could not create record directory: %w", err)
		}
	}
	return "", fmt.Errorf("no unused record directory after %d attempts: %w", recordDirAttempts, err)
}

// removeIfEmpty removes the directory dir unless something is in it, which is
// then not this server's to delete or a record worth keeping. Nor is anything
// else that has taken its place.
func removeIfEmpty(dir string) error {
	err := syscall.Rmdir(dir)
	if err == nil || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	return fmt.Errorf("could not remove record directory %s: %w", dir, err)
}

func (h *Handler) syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(h.syncRecord(d), d.Close())
}
