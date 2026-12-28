// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A filesystem without RENAME_NOREPLACE, such as NFS, is renamed on by link and
// unlink, which refuses a taken name too.
func TestRenameWithoutTheKernelFlagNeverReplacesAFile(t *testing.T) {
	for name, errno := range map[string]unix.Errno{"EINVAL": unix.EINVAL, "ENOSYS": unix.ENOSYS, "EOPNOTSUPP": unix.EOPNOTSUPP} {
		t.Run(name, func(t *testing.T) {
			original := renameat2
			t.Cleanup(func() { renameat2 = original })
			renameat2 = func(int, string, int, string, uint) error { return errno }

			checkRefusesTakenName(t, renameNoReplace)
		})
	}
}

// A journal that cannot be removed is renamed out of orphan recovery's way,
// past a sentinel already there. A directory that is not empty stands in for a
// file that rename(2) takes and unlink(2) does not.
func TestRetiringKeepsAnEarlierDeliveredSentinel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeContent(t, filepath.Join(path, "content"), "this one")
	writeContent(t, path+DeliveredSuffix, "an earlier one")

	retireCacheFile(path)

	requireContent(t, path+DeliveredSuffix, []byte("an earlier one"))
	requireContent(t, filepath.Join(numberedName(path+DeliveredSuffix, 2), "content"), []byte("this one"))
	requireGone(t, path)
}
