// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/delivery.go
package relay

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	"time"
)

// delivery is one journal that takes no more records and is to be forwarded. It
// holds no message data: the records stay in the file. The pool owns the
// journal through claim, unlocked between attempts, until it calls done.
type delivery struct {
	ctx context.Context // cancelling it ends the delivery
	// watch is what the pool listens to for cancellation: ctx, or the context
	// ctx was derived from, which many deliveries share.
	watch  context.Context
	config *config.RelayConfig
	logID  string
	path   string
	claim  *journalClaim
	// recovered marks a journal found by orphan recovery. It is renamed with
	// FlushingSuffix during an attempt, and is tried at least once whatever
	// reconnect_attempts says.
	recovered bool
	// unfinished marks an I/O session with no ExitMessage, of which only
	// maxUnfinishedDeliveries are delivered at once.
	unfinished bool
	// done is called once, when the pool is through with the journal.
	done func()
	// firstTry, if set, receives the outcome of the first attempt.
	firstTry chan<- error

	attempts int       // attempts made
	due      time.Time // when the next one is, while waiting for it
}

// cancelled returns why the delivery is to end, or nil. It asks watch as well as
// ctx: the pool acts on the cancellation of watch as soon as that is seen there,
// which can be before it has reached the contexts derived from it.
func (d *delivery) cancelled() error {
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return d.watch.Err()
}

// report passes the outcome of the first attempt on.
func (d *delivery) report(err error) {
	if d.firstTry != nil {
		d.firstTry <- err
		d.firstTry = nil
	}
}

// finish gives the journal up, and reports err if no attempt has been reported.
func (d *delivery) finish(err error) {
	func() {
		defer recoverTask("relay delivery done", "log_id", d.logID, "file", d.path)
		d.done()
	}()
	d.report(err)
}

// exhausted reports whether reconnect_attempts allows no further attempt.
func (d *delivery) exhausted() bool {
	limit := d.config.ReconnectAttempts
	if limit == -1 {
		return false
	}
	if d.recovered {
		limit = max(limit, 1)
	}
	return d.attempts >= limit
}

// attempt tries once to deliver the journal. retry reports that it is still
// there to deliver and that another attempt may succeed.
func (d *delivery) attempt() (retry bool, err error) {
	// A panic leaves the journal where it is, for the next start.
	defer func() {
		if r := recover(); r != nil {
			reportPanic(r, "relay delivery", "log_id", d.logID, "file", d.path)
			retry, err = false, fmt.Errorf("panic while flushing relay journal %s: %v", d.path, r)
		}
	}()
	if d.recovered {
		return d.attemptRecovered()
	}

	proc, err := dialUpstream(d.ctx, d.config)
	if err != nil {
		slog.Warn("Upstream connection attempt failed", "log_id", d.logID, "file", d.path, "error", err)
		return true, fmt.Errorf("failed to connect to upstream for %s: %w", d.path, err)
	}

	// Connection successful, now flush the file. Protocol operations use
	// context-aware reads/writes, so shutdown can interrupt stalled upstream I/O.
	slog.Info("Upstream connection successful, flushing cache.", "log_id", d.logID, "file", d.path)
	err = d.deliver(proc)
	if journalGone(d.path, err) {
		d.gone(err)
		return false, nil
	}
	if err != nil {
		// If ctx was cancelled, the error is expected (we closed the conn).
		if d.ctx.Err() != nil {
			slog.Info("Relay flush aborted due to session cancellation", "log_id", d.logID)
			return false, err
		}
		// A definitive refusal ends it. With the default reconnect_attempts
		// of -1 there is no other end, so without this the daemon reconnects
		// and replays a session the upstream has already refused for as long
		// as the process lives.
		// Conformance: docs/logsrvd-reference/ RELAY-049.
		if errors.Is(err, ErrUpstreamRejected) {
			return false, err // parked by deliver
		}
		slog.Error("Failed during cache flush, will retry.", "log_id", d.logID, "file", d.path, "error", err)
		return true, fmt.Errorf("failed to flush %s: %w", d.path, err)
	}
	slog.Info("Cache flush successful. Relay session finished.", "log_id", d.logID)
	return false, nil
}

func (d *delivery) gone(err error) {
	forgetWaiting(d.path)
	slog.Warn("Relay journal is no longer there to deliver; another process moved or removed it",
		"log_id", d.logID, "file", d.path, "error", err)
}

// deliver makes one delivery attempt over proc, which it closes, holding the
// journal's lock for as long as the attempt lasts. A journal the upstream
// refuses is parked before the lock is given up.
func (d *delivery) deliver(proc protocol.Processor) error {
	if err := d.claim.relock(d.path); err != nil {
		_ = proc.Close() // nothing was sent over it
		return err
	}
	defer d.claim.unlock()
	err := flushAndClose(d.ctx, proc, d.path, d.config)
	if errors.Is(err, ErrUpstreamRejected) && d.ctx.Err() == nil {
		deadLetter(d.path, RejectedSuffix, err.Error())
	}
	return err
}

// attemptRecovered is attempt for a journal found by orphan recovery.
func (d *delivery) attemptRecovered() (retry bool, err error) {
	if err := d.claim.relock(d.path); err != nil {
		if journalGone(d.path, err) || errors.Is(err, fs.ErrNotExist) {
			d.gone(err)
			return false, nil
		}
		slog.Error("Could not lock orphaned file for flushing", "path", d.path, "error", err)
		return true, fmt.Errorf("could not claim orphaned file %s: %w", d.path, err)
	}
	defer d.claim.unlock()

	// The .flushing name tells the next scan that a flush was interrupted.
	flushing := d.path + FlushingSuffix
	switch err := renameNoReplace(d.path, flushing); {
	case errors.Is(err, fs.ErrExist):
		// Another file has that name. This one is delivered under its own.
		slog.Warn("Another file has the mid-flush name of an orphaned journal; flushing it without renaming",
			"path", d.path, "other", flushing)
		flushing = d.path
	case errors.Is(err, fs.ErrNotExist):
		d.gone(err)
		return false, nil
	case err != nil:
		slog.Error("Could not rename orphaned file for flushing", "path", d.path, "error", err)
		return true, fmt.Errorf("could not rename orphaned file %s: %w", d.path, err)
	}
	// restore gives the journal its name back and reports whether it can be
	// retried here. Without it the next start's scan restores it.
	restore := func() bool {
		if flushing == d.path {
			return true
		}
		name, err := renameKeeping(flushing, d.path)
		switch {
		case err != nil:
			slog.Error("Failed to rename orphaned file back after flush failure", "path", flushing, "error", err)
		case name != d.path:
			slog.Error("Another file took the name of an orphaned journal while it was being flushed; both are kept",
				"path", d.path, "renamed_to", name)
		default:
			return true
		}
		return false
	}

	proc, err := dialUpstream(d.ctx, d.config)
	if err != nil {
		slog.Error("Failed to connect to upstream for orphaned file flush", "path", flushing, "error", err)
		return restore(), fmt.Errorf("failed to connect to upstream for %s: %w", d.path, err)
	}

	if err := flushAndClose(d.ctx, proc, flushing, d.config); err != nil {
		// A definitive rejection is not a retryable failure. Renaming it back
		// puts it in front of the next startup's orphan sweep, which gets the
		// same refusal, forever. Conformance: RELAY-049.
		if errors.Is(err, ErrUpstreamRejected) {
			deadLetter(flushing, RejectedSuffix, err.Error())
			return false, fmt.Errorf("upstream refused orphaned file %s: %w", d.path, err)
		}
		slog.Error("Failed to flush orphaned file, renaming back", "path", flushing, "error", err)
		return restore(), fmt.Errorf("failed to flush orphaned file %s: %w", d.path, err)
	}
	slog.Info("Successfully flushed orphaned relay file", "path", flushing)
	return false, nil
}

// backoff is how long the delivery waits after the attempt that just failed.
// Every failed attempt is followed by it, whatever it failed at: a failure after
// the connect succeeded is just as permanent as a refused connect, and replaying
// at once sends the upstream the same session as fast as the round trip allows.
// C never does that: what it re-queues waits relay.retry_interval
// (logsrvd/logsrvd_queue.c:194-196, logsrvd/logsrvd_conf.c:1642).
// Conformance: docs/logsrvd-reference/ RELAY-044, RELAY-049.
func (d *delivery) backoff() time.Duration {
	return logsrvclient.Backoff(d.attempts-1, d.config.MaxReconnectInterval)
}
