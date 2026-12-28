// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spool_requeue_test.go
package logshell

import (
	"net"
	"os"
	"strings"
	"testing"

	"sudosrv/internal/protocol"
)

// The deployment guide tells an operator to rename a refused journal to have it
// sent again, once what made the server refuse it has been put right.
func TestARefusedJournalRenamedAsUndeliveredIsSentAgain(t *testing.T) {
	dir := t.TempDir()
	journal := eventJournal(t, dir, "a")
	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
		if n == 0 {
			answers(errorReply("No space left on device"))(n, s, p, c)
			return
		}
		takes(n, s, p, c)
	})
	cfg := spoolConfig(dir, srv.addr)
	parked := strings.TrimSuffix(journal, journalUndelivered) + journalRejected

	if res, report := deliverNow(t, cfg); res != (SpoolResult{Failed: 1}) {
		t.Fatalf("DeliverSpool = %+v: %s", res, report)
	}
	if res, report := deliverNow(t, cfg); res != (SpoolResult{Waiting: 1}) {
		t.Fatalf("a refused journal was taken up again: %+v: %s", res, report)
	}
	if err := os.Rename(parked, journal); err != nil {
		t.Fatalf("not parked under the name the guide gives: %v", err)
	}
	if res, report := deliverNow(t, cfg); res != (SpoolResult{Delivered: 1}) {
		t.Fatalf("DeliverSpool after the rename = %+v: %s", res, report)
	}
}
