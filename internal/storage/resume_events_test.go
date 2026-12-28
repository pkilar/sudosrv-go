package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A restart cuts the transcript at the resume point but never events.jsonl: its
// records carry wall-clock times, not places in the transcript, no sudo client
// sends them again, and each is the only trace of what it reports. The restart
// record marks where the session was resumed.
func TestRestartKeepsEveryEventRecord(t *testing.T) {
	cfg := eventTestConfig(t)
	s := recordSession(t, cfg,
		ioMsg("ttyout", 1, "kept"), alertClientMsg("before"),
		ioMsg("ttyout", 1, "cut"), alertClientMsg("past the resume point"))
	path := filepath.Join(s.sessionDir, fileEvents)
	before := mustRead(t, path)

	r := resumeSession(t, cfg, s.LogID(), 1)
	send(t, r, ioMsg("ttyout", 1, "again"))
	if got := mustRead(t, filepath.Join(s.sessionDir, "ttyout")); got != "keptagain" {
		t.Fatalf("ttyout = %q, want the transcript cut", got)
	}

	after := mustRead(t, path)
	added, ok := strings.CutPrefix(after, before)
	if !ok || strings.Count(added, "\n") != 1 || !strings.Contains(added, `"restart"`) {
		t.Errorf("events.jsonl = %q, want %q and then the restart", after, before)
	}
	if _, err := os.Stat(path + cutSuffix + "1"); err == nil {
		t.Error("events.jsonl was cut")
	}
}
