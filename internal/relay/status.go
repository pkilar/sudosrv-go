// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/status.go
package relay

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sudosrv/internal/metrics"
	"sync"
)

// JournalCounts counts the journals in the relay cache that no session is
// writing. A parked journal is the only copy of a session the upstream does not
// have in full, and nothing sends or removes it: an operator has to. The same
// goes for the copy of what a restart cut from the end of a journal.
type JournalCounts struct {
	Waiting    int64 // still to be delivered
	Rejected   int64 // parked under RejectedSuffix
	Incomplete int64 // parked under IncompleteSuffix
	Failed     int64 // parked under FailedSuffix
	Cut        int64 // copies of cut-off ends, <journal>.cut<n>
}

// waitingState is the inventory state of a journal that is still to be
// delivered. The state of a parked journal is the suffix it is parked under, and
// that of a cut copy, which is filed under its own name, is cutSuffix.
const waitingState = ""

// inventory is what this process knows of those journals, by journalKey.
// ScanOrphans fills it at startup and it is updated as journals change.
var inventory = struct {
	sync.Mutex
	state  map[string]string
	counts map[string]int64 // number of journals in each state
}{state: map[string]string{}, counts: map[string]int64{}}

// noteWaiting records that the journal at path is still to be delivered.
func noteWaiting(path string) {
	inventory.Lock()
	defer inventory.Unlock()
	setStateLocked(journalKey(path), waitingState)
}

// noteParked records that the journal at path was parked under suffix.
func noteParked(path, suffix string) {
	inventory.Lock()
	defer inventory.Unlock()
	setStateLocked(journalKey(path), suffix)
}

// noteCut records the copy at path of what was cut from a journal.
func noteCut(path string) {
	inventory.Lock()
	defer inventory.Unlock()
	setStateLocked(journalKey(path), cutSuffix)
}

// isCutCopy reports whether path is named as keepTail names its copies.
func isCutCopy(path string) bool {
	_, number, found := strings.CutLast(path, ".log"+cutSuffix)
	_, err := strconv.ParseUint(number, 10, 64)
	return found && err == nil
}

// forgetWaiting drops a journal that is no longer waiting to be delivered: it
// was delivered, resumed, or taken by another process. A parked journal stays.
func forgetWaiting(path string) {
	inventory.Lock()
	defer inventory.Unlock()
	key := journalKey(path)
	if state, ok := inventory.state[key]; ok && state == waitingState {
		forgetLocked(key)
	}
}

func setStateLocked(key, state string) {
	if old, ok := inventory.state[key]; ok {
		inventory.counts[old]--
	}
	inventory.state[key] = state
	inventory.counts[state]++
	publishLocked()
}

func forgetLocked(key string) {
	inventory.counts[inventory.state[key]]--
	delete(inventory.state, key)
	publishLocked()
}

func countsLocked() JournalCounts {
	return JournalCounts{
		Waiting:    inventory.counts[waitingState],
		Rejected:   inventory.counts[RejectedSuffix],
		Incomplete: inventory.counts[IncompleteSuffix],
		Failed:     inventory.counts[FailedSuffix],
		Cut:        inventory.counts[cutSuffix],
	}
}

func publishLocked() {
	c := countsLocked()
	metrics.Global.SetRelayJournals(c.Waiting, c.Rejected, c.Incomplete, c.Failed)
}

// CurrentJournalCounts returns the counts, after dropping the journals whose
// files are gone, such as parked ones an operator has dealt with. It updates
// the metrics to match. A file the operator adds or renames back is only seen
// at the next start.
func CurrentJournalCounts() JournalCounts {
	inventory.Lock()
	defer inventory.Unlock()
	for key, state := range inventory.state {
		if !journalExists(key, state) {
			forgetLocked(key)
		}
	}
	return countsLocked()
}

// journalExists reports false only when the file of a journal in this state is
// known to be missing.
func journalExists(key, state string) bool {
	names := []string{key + state}
	switch state {
	case cutSuffix:
		names = []string{key}
	case waitingState:
		// A delivery attempt may be renaming it between the two names.
		names = []string{key, key + FlushingSuffix, key}
	}
	for _, name := range names {
		if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// scanInventory records the journals found in the cache directory at startup
// and logs the totals, at WARN when any journal is parked.
func scanInventory(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if strings.HasSuffix(journalKey(path), ".log") {
			noteWaiting(path)
			continue
		}
		if isCutCopy(path) {
			noteCut(path)
			continue
		}
		for _, suffix := range []string{RejectedSuffix, IncompleteSuffix, FailedSuffix} {
			if base, ok := strings.CutSuffix(path, suffix); ok && strings.HasSuffix(base, ".log") {
				noteParked(base, suffix)
			}
		}
	}

	c := CurrentJournalCounts()
	level, message := slog.LevelInfo, "Relay journals at startup"
	if c.Rejected+c.Incomplete+c.Failed+c.Cut > 0 {
		level = slog.LevelWarn
		message = "Relay cache holds parked journals or cut-off ends that did not reach the upstream; nothing will retry them"
	}
	slog.Log(context.Background(), level, message, "directory", dir,
		"waiting", c.Waiting, "rejected", c.Rejected, "incomplete", c.Incomplete, "failed", c.Failed, "cut", c.Cut)
	return nil
}
