// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/config"

	"golang.org/x/sys/unix"
)

// withoutRenames stands in for a filesystem that has no RENAME_NOREPLACE and,
// unless links is set, no hard links either.
func withoutRenames(t *testing.T, links bool) {
	t.Helper()
	rename, link := renameat2, hardLink
	t.Cleanup(func() { renameat2, hardLink = rename, link })
	renameat2 = func(int, string, int, string, uint) error { return unix.EINVAL }
	if !links {
		hardLink = func(oldPath, newPath string) error {
			return &os.LinkError{Op: "link", Old: oldPath, New: newPath, Err: unix.EPERM}
		}
	}
}

// Delivery renames a journal before it sends it, so with neither kind of rename
// every journal would be retried for ever. Startup refuses instead.
func TestStartupRefusesACacheWithoutNoReplaceRename(t *testing.T) {
	withoutRenames(t, false)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, parkedID+FlushingSuffix), "the session")

	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir})
	if !errors.Is(err, ErrNoReplaceRename) || files != nil {
		t.Fatalf("ScanOrphans = %v, %v, want ErrNoReplaceRename", files, err)
	}
	for _, say := range []string{dir, "RENAME_NOREPLACE", "hard links"} {
		if !strings.Contains(err.Error(), say) {
			t.Errorf("error %q does not name %q", err, say)
		}
	}
	if got := dirNames(t, dir); !slices.Equal(got, []string{parkedID + FlushingSuffix}) {
		t.Errorf("cache holds %v, want only the journal as it was", got)
	}
}

func TestCheckNoReplaceRename(t *testing.T) {
	t.Run("the kernel flag", func(t *testing.T) {
		dir := t.TempDir()
		if err := CheckNoReplaceRename(dir); err != nil {
			t.Fatalf("CheckNoReplaceRename: %v", err)
		}
		if got := dirNames(t, dir); len(got) != 0 {
			t.Errorf("left behind: %v", got)
		}
	})
	t.Run("hard links only", func(t *testing.T) {
		withoutRenames(t, true)
		dir := t.TempDir()
		if err := CheckNoReplaceRename(dir); err != nil {
			t.Fatalf("CheckNoReplaceRename: %v", err)
		}
		if got := dirNames(t, dir); len(got) != 0 {
			t.Errorf("left behind: %v", got)
		}
	})
	// What keeps a file from being made says nothing of the filesystem.
	t.Run("no directory", func(t *testing.T) {
		err := CheckNoReplaceRename(filepath.Join(t.TempDir(), "missing"))
		if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNoReplaceRename) {
			t.Errorf("CheckNoReplaceRename = %v, want fs.ErrNotExist alone", err)
		}
	})
}

// Where the old name cannot be removed, the new one is taken back: a journal is
// never left under two names by a rename that reported failure.
func TestLinkRenameRollsBackWhenTheOldNameStays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a name from a directory whatever its mode")
	}
	kept, target := t.TempDir(), t.TempDir()
	oldPath := filepath.Join(kept, parkedID)
	writeFile(t, oldPath, "the session")
	// A link to the file can be made elsewhere, but its name cannot be removed.
	if err := os.Chmod(kept, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(kept, 0o700); err != nil {
			t.Errorf("chmod: %v", err)
		}
	})

	newPath := filepath.Join(target, parkedID+RejectedSuffix)
	if err := linkNoReplace(oldPath, newPath); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("linkNoReplace = %v, want fs.ErrPermission", err)
	}
	requireContent(t, oldPath, []byte("the session"))
	requireGone(t, newPath)
}
