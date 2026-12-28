package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sudosrv/internal/logshell"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"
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
	var record bytes.Buffer
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		InfoMsgs: []*pb.InfoMessage{{Key: "submituid", Value: &pb.InfoMessage_Numval{Numval: int64(os.Getuid())}}},
	}}}
	if err := logsrvclient.WriteMessage(&record, accept); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spool, "logsh-b.v2.journal"), record.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := deliverSpool(context.Background(), cfg); got != exitGeneral {
		t.Errorf("an undeliverable journal: exit %d, want %d", got, exitGeneral)
	}

	// A journal the run did not get to is also something the timer should show.
	cfg.Server.DeliveryRunTimeout = time.Nanosecond
	if got := deliverSpool(context.Background(), cfg); got != exitGeneral {
		t.Errorf("a run out of time: exit %d, want %d", got, exitGeneral)
	}

	cfg.Server.JournalDirectory = ""
	if got := deliverSpool(context.Background(), cfg); got != exitGeneral {
		t.Errorf("no spool: exit %d, want %d", got, exitGeneral)
	}
}
