// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/rename.go
package relay

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// Every file in the cache directory can be the only copy of what it holds, and
// rename(2) destroys the file that has the target name. Nothing here renames
// that way.

// renameNoReplace gives the file at oldPath the name newPath. Where newPath
// names another file it changes nothing and returns an error matching
// fs.ErrExist.
func renameNoReplace(oldPath, newPath string) error {
	err := renameExclusive(oldPath, newPath)
	// A crash between the link and the unlink of linkNoReplace leaves both
	// names on one file, and then removing the old one completes the rename.
	if errors.Is(err, fs.ErrExist) && oldPath != newPath && sameFile(oldPath, newPath) {
		return os.Remove(oldPath)
	}
	return err
}

// hardLink is a variable so that a test can stand in for a filesystem without
// hard links.
var hardLink = os.Link

// linkNoReplace is renameNoReplace for a system or filesystem that cannot
// rename without replacing: link(2) refuses a name that is taken.
func linkNoReplace(oldPath, newPath string) error {
	if err := hardLink(oldPath, newPath); err != nil {
		return err
	}
	if err := os.Remove(oldPath); err != nil {
		// Both names lead to the file: take the new one back.
		return errors.Join(err, os.Remove(newPath))
	}
	return nil
}

// ErrNoReplaceRename means a directory is on a filesystem that offers no way to
// rename a file without destroying one that has the new name.
var ErrNoReplaceRename = errors.New("the filesystem has neither RENAME_NOREPLACE nor hard links")

// CheckNoReplaceRename tries on a file of its own the rename that every journal
// in dir depends on: one that is sent is first renamed, and without it delivery
// is retried for ever. The error matches ErrNoReplaceRename if the rename is
// what failed, and not the file it was to be tried on.
func CheckNoReplaceRename(dir string) (retErr error) {
	f, err := os.CreateTemp(dir, "rename-probe-*.tmp")
	if err != nil {
		return fmt.Errorf("relay cache directory %s: create a file to try renaming: %w", dir, err)
	}
	name := f.Name()
	defer func() {
		if err := os.Remove(name); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove the rename probe: %w", err))
		}
	}()
	if err := f.Close(); err != nil {
		return fmt.Errorf("relay cache directory %s: close the rename probe: %w", dir, err)
	}
	renamed := name + ".renamed"
	if err := renameNoReplace(name, renamed); err != nil {
		return fmt.Errorf("relay cache directory %s cannot be used: %w, and relay mode needs one of them: %w",
			dir, ErrNoReplaceRename, err)
	}
	name = renamed
	return nil
}

func sameFile(a, b string) bool {
	first, errFirst := os.Lstat(a)
	second, errSecond := os.Lstat(b)
	return errFirst == nil && errSecond == nil && os.SameFile(first, second)
}

// maxNumberedNames bounds the search for a free name.
const maxNumberedNames = 1000

// renameKeeping renames the journal at oldPath to want or, where another file
// has that name, to the first free numbered form of it. It returns the name
// the journal now has.
func renameKeeping(oldPath, want string) (string, error) {
	name := want
	for n := 2; ; n++ {
		err := renameNoReplace(oldPath, name)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, fs.ErrExist) || n > maxNumberedNames {
			return "", err
		}
		name = numberedName(want, n)
	}
}

// numberedName puts n ahead of the ".log" of a journal's name, so that the
// result ends as the name did: orphan recovery and the inventory of parked
// journals treat it as they would the original.
func numberedName(path string, n int) string {
	at := strings.LastIndex(path, ".log")
	if at < 0 {
		at = len(path)
	}
	return path[:at] + "." + strconv.Itoa(n) + path[at:]
}
