// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/parked.go

package relay

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Where the filesystem cannot rename without replacing, a journal is parked by
// linking it under the new name and removing the old one. A crash in between
// leaves it under both, and the .log name would be delivered although the
// journal was parked, or had been delivered already.

// dropParkedNames removes from files, and from the disk, each journal that also
// has a parked name. What it holds stays under that name. It runs before
// anything is served, so that no restart can write to such a journal first.
func dropParkedNames(dir string, files []string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list relay cache directory: %w", err)
	}
	var parked []string
	for _, e := range entries {
		for _, suffix := range []string{RejectedSuffix, IncompleteSuffix, FailedSuffix, DeliveredSuffix} {
			if base, ok := strings.CutSuffix(e.Name(), suffix); ok && strings.HasSuffix(base, ".log") {
				parked = append(parked, filepath.Join(dir, e.Name()))
			}
		}
	}
	return slices.DeleteFunc(files, func(path string) bool { return dropIfParked(path, parked) }), nil
}

// dropIfParked removes the name path if one of the parked names is the same
// file, and reports whether the journal is therefore not to be delivered.
func dropIfParked(path string, parked []string) bool {
	at := slices.IndexFunc(parked, func(name string) bool { return sameFile(path, name) })
	if at < 0 {
		return false
	}
	// Another daemon sharing the directory may be working on it.
	claim, err := claimJournal(path, 0)
	if err != nil {
		if !errors.Is(err, errJournalInUse) && !errors.Is(err, fs.ErrNotExist) {
			slog.Error("Could not claim a journal that has a parked name; it is not sent", "path", path, "error", err)
		}
		return true
	}
	defer claim.release()
	// Looked at again, now that nothing else can be renaming it.
	if !sameFile(path, parked[at]) {
		return false
	}
	if err := os.Remove(path); err != nil {
		slog.Error("Could not remove the second name of a parked journal; it is not sent",
			"path", path, "parked_as", parked[at], "error", err)
		return true
	}
	slog.Warn("Removed the second name a crash left on a parked journal; it is not sent again",
		"path", path, "parked_as", parked[at])
	return true
}
