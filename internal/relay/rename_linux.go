// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/rename_linux.go
package relay

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// renameat2 is a variable so that a test can stand in for a filesystem that
// does not support the flag, such as NFS.
var renameat2 = unix.Renameat2

func renameExclusive(oldPath, newPath string) error {
	err := renameat2(unix.AT_FDCWD, oldPath, unix.AT_FDCWD, newPath, unix.RENAME_NOREPLACE)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP):
		return linkNoReplace(oldPath, newPath)
	}
	return &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: err}
}
