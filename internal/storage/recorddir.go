// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/recorddir.go

package storage

import (
	"os"
	"uuid"
)

// CreateUUIDRecordDir creates the directory of a record filed in the UUID
// layout below logDirectory, by the rules sessions follow: the leaf is created
// exclusively, so the error matches fs.ErrExist when it is already taken, and
// it is never placed inside a session of the older aa/bb/cc layout. It returns
// the directory created, which is therefore not always
// UUIDHierarchyPath(logDirectory, id).
func CreateUUIDRecordDir(logDirectory string, id uuid.UUID, perm os.FileMode) (string, error) {
	return createUUIDSessionDir(logDirectory, UUIDHierarchyPath(logDirectory, id), perm)
}

// OpenRecordDir pins dir, a directory CreateUUIDRecordDir made below
// logDirectory, the way a session directory is pinned: file operations through
// the root stay in the directory opened, whatever its name comes to lead to
// afterwards. It refuses a symlink in the place of dir, and one above it that
// leads out of logDirectory. The caller closes the root.
func OpenRecordDir(logDirectory, dir string) (*os.Root, error) {
	return openSessionRoot(logDirectory, dir)
}
