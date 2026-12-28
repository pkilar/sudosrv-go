// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"sudosrv/internal/config"
)

// The copies of what restarts cut from journals are evidence somebody has to
// look at, so they are counted like parked journals.
func TestStartupCountsTheCutCopiesInTheCache(t *testing.T) {
	dir := t.TempDir()
	put := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	journal := put("a.log")
	first := put("a.log.cut1")
	put("a.log.cut2")
	put("b.log.rejected")
	put("b.log.cut12") // of a journal that has since been parked
	// Not names a copy is ever given.
	for _, name := range []string{"c.log.cut", "c.log.cutx", "c.log.cut-1", "c.log.cut1.bak", "c.cut1", "c.log.cut1x"} {
		put(name)
	}
	logs := recordLogs(t)

	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir})
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if !slices.Equal(files, []string{journal}) {
		t.Errorf("orphans = %v, want only the journal: a cut copy is never delivered", files)
	}
	want := JournalCounts{Waiting: 1, Rejected: 1, Cut: 3}
	if got := CurrentJournalCounts(); got != want {
		t.Errorf("counts = %+v, want %+v", got, want)
	}
	found := logs.find("Relay cache holds")
	if len(found) != 1 || found[0].level != slog.LevelWarn || found[0].attrs["cut"] != "3" {
		t.Errorf("startup line = %+v, want one WARN with cut=3", found)
	}

	if err := os.Remove(first); err != nil {
		t.Fatalf("remove: %v", err)
	}
	want.Cut = 2
	if got := CurrentJournalCounts(); got != want {
		t.Errorf("counts after removing a copy = %+v, want %+v", got, want)
	}
}

// Cut copies alone are reason enough for the startup warning.
func TestStartupWarnsOfACutCopyAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.log.cut1"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	logs := recordLogs(t)
	if _, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir}); err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if found := logs.find("Relay cache holds"); len(found) != 1 || found[0].level != slog.LevelWarn {
		t.Errorf("startup line = %+v, want one WARN", found)
	}
}

func TestARestartThatCutsAJournalCountsTheCopy(t *testing.T) {
	torn := recordBytes(t, secTtyout("two"))
	j, _, _ := interruptedJournal(t, torn[:len(torn)-1])
	before := CurrentJournalCounts().Cut

	if err := restartAndClose(t, j); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if got := CurrentJournalCounts().Cut; got != before+1 {
		t.Errorf("cut copies = %d, want %d", got, before+1)
	}
}
