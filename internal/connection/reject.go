// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/reject.go
package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"sudosrv/internal/config"
	"sudosrv/internal/storage"

	"uuid"
)

// errRejectNotStored marks a reject record that could not be made durable. Its
// text is what sudo_logsrvd sends the client for the same failure
// (logsrvd/logsrvd_local.c:308).
var errRejectNotStored = errors.New("error logging reject event")

// recordDirAttempts bounds the search for an unused record directory.
const recordDirAttempts = 16

// storeRejectRecord writes data as log.json in a new directory of its own under
// the log directory and returns that file's path. It never writes into a
// directory that already exists, because that directory may hold another audit
// record. The file and every directory entry leading to it from the log
// directory are fsynced before it returns.
func storeRejectRecord(cfg *config.LocalStorageConfig, data []byte, newID func() uuid.UUID) (path string, retErr error) {
	dir, err := createRecordDir(cfg.LogDirectory, os.FileMode(cfg.EffectiveDirMode()), newID)
	if err != nil {
		return "", err
	}

	// Everything inside the new directory is resolved against its descriptor,
	// so a symlink cannot redirect the write.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("could not open record directory %s: %w", dir, err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("could not close record directory %s: %w", dir, err))
		}
	}()

	path = filepath.Join(dir, "log.json")
	f, err := root.OpenFile("log.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(cfg.EffectiveFileMode()))
	if err != nil {
		return "", fmt.Errorf("could not create %s: %w", path, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return "", fmt.Errorf("could not write %s: %w", path, err)
	}

	// The file's own fsync does not persist the names that lead to it.
	top := filepath.Clean(cfg.LogDirectory)
	for d := dir; ; d = filepath.Dir(d) {
		if err := syncDir(d); err != nil {
			return "", fmt.Errorf("could not sync directory %s: %w", d, err)
		}
		if d == top || d == filepath.Dir(d) {
			return path, nil
		}
	}
}

// createRecordDir creates a directory in the UUID hierarchy that did not exist
// before, drawing a new UUID whenever the one tried is already taken.
func createRecordDir(logDirectory string, mode os.FileMode, newID func() uuid.UUID) (string, error) {
	var dir string
	for range recordDirAttempts {
		dir = storage.UUIDHierarchyPath(logDirectory, newID())
		if err := os.MkdirAll(filepath.Dir(dir), mode); err != nil {
			return "", fmt.Errorf("could not create record parent directory: %w", err)
		}
		// Mkdir, not MkdirAll: it fails if the leaf is already there.
		err := os.Mkdir(dir, mode)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("could not create record directory: %w", err)
		}
	}
	return "", fmt.Errorf("no unused record directory after %d attempts, last tried %s: %w",
		recordDirAttempts, dir, fs.ErrExist)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
