// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"testing"
	"time"
)

// The pool hears of a cancellation before it has reached every context derived
// from the one cancelled, a session's among them, and drops the queued journals
// all the same.
func TestCancellationStillSpreadingDropsQueuedDeliveries(t *testing.T) {
	WaitDeliveries()
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	cfg.MaxReconnectInterval = time.Hour
	up := &switchedUpstream{}
	up.down.Store(true)
	ctx, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	sessions, _ := completedSessions(withDialer(ctx, up.dial), t, cfg, 8, nil)
	eventually(t, "the journals to be delayed", func() bool {
		_, delayed := queueSizes()
		return delayed == len(sessions)
	})
	postponeDelayed(time.Hour)
	// Cancelling takes as long as there are contexts to cancel, in no order.
	for range 100_000 {
		_, cancel := context.WithCancel(ctx)
		defer cancel()
	}

	shutdown()

	for _, s := range sessions {
		requireFinished(t, s)
		requireUnowned(t, s.cacheFileName)
	}
}
