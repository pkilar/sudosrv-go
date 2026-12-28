// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/resend.go
package relay

import (
	"errors"
	"log/slog"
	"sync"
)

// sendCounts holds, for each journal that has been sent upstream and not yet
// confirmed, how many times that has happened since the process started.
var sendCounts struct {
	sync.Mutex
	byJournal map[string]int
}

// noteSend records how an attempt that wrote records to the upstream ended. An
// unconfirmed journal is sent again from the start, so the upstream may hold its
// records more than once, and an operator has to be able to see that loop.
func noteSend(path string, outcome error) {
	key := journalKey(path)
	sendCounts.Lock()
	defer sendCounts.Unlock()
	// Delivered or refused: it is not sent again.
	if outcome == nil || errors.Is(outcome, ErrUpstreamRejected) {
		delete(sendCounts.byJournal, key)
		return
	}
	if sendCounts.byJournal == nil {
		sendCounts.byJournal = make(map[string]int)
	}
	sendCounts.byJournal[key]++
	slog.Warn("Relay journal was sent upstream but not confirmed; it is kept and will be sent again, so the upstream may hold its records more than once",
		"file", key, "times_sent", sendCounts.byJournal[key], "error", outcome)
}
