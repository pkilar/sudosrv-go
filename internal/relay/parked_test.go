// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"sudosrv/internal/config"
)

const parkedID = "22222222-2222-2222-2222-222222222222.log"

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func linkFile(t *testing.T, oldPath, newPath string) {
	t.Helper()
	if err := os.Link(oldPath, newPath); err != nil {
		t.Fatalf("link: %v", err)
	}
}

func scanNames(t *testing.T, dir string) []string {
	t.Helper()
	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir})
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = filepath.Base(f)
	}
	return names
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read directory: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A crash between the link and the unlink that park a journal leaves it under
// both names. Only the parked one stays, and nothing is sent.
func TestOrphanRecoveryDoesNotSendAJournalThatAlsoHasAParkedName(t *testing.T) {
	const stem = "22222222-2222-2222-2222-222222222222"
	cases := map[string]struct {
		// names are the names of the one file the crash left.
		journal, parked string
		// taken is a name an earlier journal already has.
		taken string
	}{
		"rejected":                {journal: parkedID, parked: parkedID + RejectedSuffix},
		"incomplete":              {journal: parkedID, parked: parkedID + IncompleteSuffix},
		"failed":                  {journal: parkedID, parked: parkedID + FailedSuffix},
		"delivered":               {journal: parkedID, parked: parkedID + DeliveredSuffix},
		"parked while being sent": {journal: parkedID + FlushingSuffix, parked: parkedID + RejectedSuffix},
		"under a numbered name": {journal: parkedID, parked: stem + ".2.log" + RejectedSuffix,
			taken: parkedID + RejectedSuffix},
		"a numbered journal": {journal: stem + ".2.log", parked: stem + ".2.log" + IncompleteSuffix},
		"restored under a numbered name": {journal: parkedID + FlushingSuffix, parked: parkedID + RejectedSuffix,
			taken: parkedID},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, c.journal), "the session")
			linkFile(t, filepath.Join(dir, c.journal), filepath.Join(dir, c.parked))
			want := []string{c.parked}
			var send []string
			if c.taken != "" {
				writeFile(t, filepath.Join(dir, c.taken), "another")
				want = append(want, c.taken)
				if c.taken == parkedID {
					send = []string{parkedID}
				}
			}
			// Twice: what the first start leaves, the next must leave too.
			for start := range 2 {
				if got := scanNames(t, dir); !slices.Equal(got, send) {
					t.Errorf("start %d: journals to send = %v, want %v", start, got, send)
				}
				got := dirNames(t, dir)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("start %d: cache holds %v, want %v", start, got, want)
				}
				requireContent(t, filepath.Join(dir, c.parked), []byte("the session"))
			}
		})
	}
}

// Only a second name of the same file says that a journal was parked.
func TestOrphanRecoverySendsAJournalWithoutAParkedTwin(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"a parked journal of the same name": func(t *testing.T, path string) {
			writeFile(t, path+RejectedSuffix, "the session")
		},
		"a second name that parks nothing": func(t *testing.T, path string) {
			linkFile(t, path, path+".bak")
		},
		"a parked symlink to it": func(t *testing.T, path string) {
			if err := os.Symlink(path, path+RejectedSuffix); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, parkedID)
			writeFile(t, path, "the session")
			arrange(t, path)
			if got := scanNames(t, dir); !slices.Equal(got, []string{parkedID}) {
				t.Errorf("journals to send = %v, want %s", got, parkedID)
			}
			requireContent(t, path, []byte("the session"))
		})
	}
}

// A journal another owner is working on is neither removed nor sent.
func TestOrphanRecoveryLeavesAnOwnedJournalWithAParkedName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, parkedID)
	writeFile(t, path, "the session")
	linkFile(t, path, path+RejectedSuffix)
	claim, err := claimJournal(path, 0)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	defer claim.release()
	if got := scanNames(t, dir); len(got) != 0 {
		t.Errorf("journals to send = %v, want none", got)
	}
	requireContent(t, path, []byte("the session"))
}

// The inventory counts it as parked and not as waiting.
func TestDroppedSecondNameIsCountedOnce(t *testing.T) {
	const stem = "33333333-3333-3333-3333-333333333333"
	dir := t.TempDir()
	path := filepath.Join(dir, stem+".log")
	writeFile(t, path, "the session")
	linkFile(t, path, filepath.Join(dir, stem+".2.log"+IncompleteSuffix))
	before := CurrentJournalCounts()
	scanNames(t, dir)
	after := CurrentJournalCounts()
	if waiting, parked := after.Waiting-before.Waiting, after.Incomplete-before.Incomplete; waiting != 0 || parked != 1 {
		t.Errorf("counts rose by %d waiting and %d incomplete, want 0 and 1", waiting, parked)
	}
}
