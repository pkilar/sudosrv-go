// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/progress.go
package logsrvclient

import (
	"context"
	"fmt"
	"sync"
	"time"

	"sudosrv/internal/protocol"
)

// progressLooks is how many times in a timeout the acknowledged bytes are looked
// at, so that a wait ends at most a tenth of it late.
const progressLooks = 10

// progressWait ends a wait on a server that has stopped getting anywhere: it
// cancels ctx once timeout has passed without progress. The caller reports its
// own with advanced; on Linux the server acknowledging more data counts too.
type progressWait struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	timeout time.Duration
	acked   func() uint64 // the bytes the server has acknowledged so far

	mu    sync.Mutex
	timer *time.Timer
	seen  uint64    // what acked returned at the last look
	since time.Time // when progress was last made
}

func watchProgress(parent context.Context, proc protocol.Processor, timeout time.Duration) *progressWait {
	w := &progressWait{timeout: timeout, acked: func() uint64 { return 0 }, since: time.Now()}
	if up, ok := proc.(*upstreamConn); ok && up.tcp != nil {
		w.acked = func() uint64 { return bytesAcked(up.tcp) }
	}
	w.ctx, w.cancel = context.WithCancelCause(parent)
	w.seen = w.acked()
	w.mu.Lock() // look reads timer
	defer w.mu.Unlock()
	w.timer = time.AfterFunc(w.pause(timeout), w.look)
	return w
}

// pause is how long to wait for the next look, with left still to go.
func (w *progressWait) pause(left time.Duration) time.Duration {
	return min(left, max(w.timeout/progressLooks, time.Millisecond))
}

// look ends the wait if it has run out, and otherwise looks again later.
func (w *progressWait) look() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx.Err() != nil {
		return
	}
	if acked := w.acked(); acked > w.seen {
		w.seen, w.since = acked, time.Now()
	}
	left := w.timeout - time.Since(w.since)
	if left <= 0 {
		w.cancel(fmt.Errorf("no progress from the server for %v: %w", w.timeout, context.DeadlineExceeded))
		return
	}
	w.timer.Reset(w.pause(left))
}

// advanced starts the timeout over.
func (w *progressWait) advanced() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since = time.Now()
}

func (w *progressWait) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timer.Stop()
	w.cancel(context.Canceled)
}
