// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spool_turns_test.go
package logshell

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// slowJournal is eventJournal marked as one a delivery has run out of time on.
func slowJournal(t *testing.T, dir, id string) string {
	t.Helper()
	path := eventJournal(t, dir, id)
	if err := os.Chmod(path, 0o600|outOfTime); err != nil {
		t.Fatal(err)
	}
	return path
}

// waitedInTurn is waitedSince for journals whose marks it keeps: each has
// waited since after the one before it.
func waitedInTurn(t *testing.T, paths ...string) {
	t.Helper()
	var last time.Time
	for _, path := range paths {
		for {
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			// A change of mode sets the time without changing the mode.
			if err := os.Chmod(path, info.Mode()&(os.ModePerm|outOfTime)); err != nil {
				t.Fatal(err)
			}
			if info, err = os.Lstat(path); err != nil {
				t.Fatal(err)
			}
			if at := lastChanged(info); at.After(last) {
				last = at
				break
			}
		}
	}
}

// triedInRun runs one delivery and returns the ids of the journals it tried.
func triedInRun(t *testing.T, cfg *Config) []string {
	t.Helper()
	_, report := deliverNow(t, cfg)
	var ids []string
	for line := range strings.Lines(report) {
		if name, ok := strings.CutPrefix(line, "not delivered: "+JournalPrefix); ok {
			id, _, _ := strings.Cut(name, ".")
			ids = append(ids, id)
		}
	}
	return ids
}

// Enough journals that have not run out of time would take up every run, so one
// that has is tried as well as them.
func TestAMarkedJournalIsTriedHoweverManyNewOnesAreWaiting(t *testing.T) {
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	marked := slowJournal(t, dir, "slow")
	waitedInTurn(t, marked, eventJournal(t, dir, "a"), eventJournal(t, dir, "b"), eventJournal(t, dir, "c"))

	for i, fresh := range []string{"a", "b", "c"} {
		got := triedInRun(t, cfg)
		if want := []string{fresh, "slow"}; !slices.Equal(got, want) {
			t.Fatalf("run %d tried %q, want %q", i+1, got, want)
		}
		// The next run has nothing marked but the one.
		if err := os.Remove(dir + "/" + JournalPrefix + fresh + journalLockedSuffix); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOnlyOneMarkedJournalIsTriedOnceARunHasTakenItsTime(t *testing.T) {
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	waitedInTurn(t, slowJournal(t, dir, "s1"), slowJournal(t, dir, "s2"), slowJournal(t, dir, "s3"),
		eventJournal(t, dir, "a"), eventJournal(t, dir, "b"))

	res, report := deliverNow(t, cfg)
	if res.Failed != 2 || res.NotTried != 3 {
		t.Errorf("DeliverSpool = %+v: %s", res, report)
	}
	for _, name := range []string{"a", "s1"} {
		if !strings.Contains(report, "not delivered: "+JournalPrefix+name+".") {
			t.Errorf("%s was not tried: %s", name, report)
		}
	}
	// The marked ones have their turns in the order they have waited.
	if got := triedInRun(t, cfg); !slices.Contains(got, "s2") || slices.Contains(got, "s1") || slices.Contains(got, "s3") {
		t.Errorf("then tried %q, want s2 as the marked one", got)
	}
}

// Its owner can hold the lock of a marked journal for as long as they like.
func TestAHeldMarkedJournalDoesNotTakeTheTurn(t *testing.T) {
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	first := slowJournal(t, dir, "held")
	waitedInTurn(t, first, slowJournal(t, dir, "s"), eventJournal(t, dir, "a"))
	held, err := holdJournal(first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := held.Close(); err != nil {
			t.Error(err)
		}
	})

	if got, want := triedInRun(t, cfg), []string{"a", "s"}; !slices.Equal(got, want) {
		t.Errorf("tried %q, want %q", got, want)
	}
}

// An account's new journals do not count against its marked one: that would put
// it behind every other account's, however long it had waited.
func TestAnOwnersNewJournalsDoNotCostItsMarkedOneTheTurn(t *testing.T) {
	ownedByID(t)
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	waitedInTurn(t, slowJournal(t, dir, "v1"), slowJournal(t, dir, "w1"), eventJournal(t, dir, "v2"))

	if got, want := triedInRun(t, cfg), []string{"v2", "v1"}; !slices.Equal(got, want) {
		t.Errorf("tried %q, want %q", got, want)
	}
}
