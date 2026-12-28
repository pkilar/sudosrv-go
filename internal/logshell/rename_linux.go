// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/rename_linux.go
package logshell

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// renameat2 is a variable so that a test can stand in for a filesystem that
// does not support the flag, such as NFS, or for one that fails.
var renameat2 = unix.Renameat2

func renameExclusive(from, to string) error {
	err := renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP):
		return linkNoReplace(from, to)
	}
	return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
}

// lastChanged is when the file was last written, renamed or had its mode set.
// Unlike the modification time, its owner cannot put it back.
func lastChanged(info os.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctim.Unix())
	}
	return info.ModTime()
}
