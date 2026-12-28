package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"sudosrv/internal/logshell"
)

// The timer learns of a delivery that failed from the exit status, and a journal
// only a person can deal with does not fail every run after it.
func TestDeliverSpoolExitStatus(t *testing.T) {
	cfg := logshell.DefaultConfig()
	cfg.Server.LogServers = []string{"127.0.0.1:1"}

	spool := t.TempDir()
	cfg.Server.JournalDirectory = spool
	if err := os.WriteFile(filepath.Join(spool, "logsh-a.v2.journal.incomplete"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := deliverSpool(context.Background(), cfg); got != exitOK {
		t.Errorf("a journal waiting for a person: exit %d, want %d", got, exitOK)
	}

	// A whole event-only session, with no server to take it.
	record := []byte{0, 0, 0, 2, 0x0a, 0x00}
	if err := os.WriteFile(filepath.Join(spool, "logsh-b.v2.journal"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := deliverSpool(context.Background(), cfg); got != exitGeneral {
		t.Errorf("an undeliverable journal: exit %d, want %d", got, exitGeneral)
	}

	cfg.Server.JournalDirectory = ""
	if got := deliverSpool(context.Background(), cfg); got != exitGeneral {
		t.Errorf("no spool: exit %d, want %d", got, exitGeneral)
	}
}
