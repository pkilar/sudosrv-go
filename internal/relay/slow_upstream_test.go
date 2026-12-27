// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"strings"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An upstream that needs far longer than response_timeout for a long journal,
// one durable write a record, is waited for and sent it once.
func TestSlowUpstreamIsSentAnEventOnlyJournalOnce(t *testing.T) {
	msgs := []*pb.ClientMessage{eventOnlyAccept()}
	for range 30 {
		msgs = append(msgs, eventOnlyAccept())
	}
	msgs = append(msgs, exitMsg())
	j := newParkedJournal(t, msgs...)

	var received atomic.Int32
	addr := startExchangeUpstream(t, nil, func(proc protocol.Processor, _ net.Conn) {
		for {
			if _, err := proc.ReadClientMessage(); err != nil {
				return
			}
			received.Add(1)
			time.Sleep(50 * time.Millisecond) // one durable write
		}
	})
	cfg := durabilityConfig(addr)
	cfg.ResponseTimeout = 500 * time.Millisecond

	if err := flushParked(t, j, cfg); err != nil {
		t.Fatalf("flush: %v", err)
	}
	requireGone(t, j.path, j.path+FlushingSuffix)
	if got := received.Load(); got != int32(len(msgs)) {
		t.Errorf("upstream received %d records, want %d", got, len(msgs))
	}
}

// sendWarnings collects the times_sent of the warnings about path.
type sendWarnings struct {
	mu  sync.Mutex
	log bytes.Buffer
}

func (w *sendWarnings) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.log.Write(p)
}

func (w *sendWarnings) counts(t *testing.T, path string) (counts []int) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for line := range strings.Lines(w.log.String()) {
		var entry struct {
			Level     string `json:"level"`
			File      string `json:"file"`
			TimesSent int    `json:"times_sent"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry.TimesSent > 0 && entry.File == path {
			if entry.Level != "WARN" {
				t.Errorf("times_sent logged at %s", entry.Level)
			}
			counts = append(counts, entry.TimesSent)
		}
	}
	return counts
}

func TestAResentJournalIsReportedWithItsSendCount(t *testing.T) {
	warnings := &sendWarnings{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(warnings, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	release := make(chan struct{})
	addr := startExchangeUpstream(t, nil, neverClose(release), neverClose(release), takeAndClose, neverClose(release))
	t.Cleanup(func() { close(release) })
	cfg := durabilityConfig(addr)
	cfg.ResponseTimeout = 100 * time.Millisecond
	j, want := eventSession(t)

	for range 2 {
		if err := flushParked(t, j, cfg); err == nil {
			t.Fatal("flush succeeded against an upstream that never closed")
		}
		requireKeptForRetry(t, j, want)
	}
	if got := warnings.counts(t, j.path); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("times_sent warnings = %v, want [1 2]", got)
	}

	// Delivery ends the count: the same path starts again from one.
	if err := flushParked(t, j, cfg); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := os.WriteFile(j.path, want, 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	if err := flushParked(t, j, cfg); err == nil {
		t.Fatal("flush succeeded against an upstream that never closed")
	}
	if got := warnings.counts(t, j.path); len(got) != 3 || got[2] != 1 {
		t.Errorf("times_sent warnings after a delivery = %v, want [1 2 1]", got)
	}
}
