// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/delivery.go
package relay

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	"time"
)

// delivery forwards one journal that takes no more records. Its owner holds it
// through claim, unlocked, for as long as run lasts.
type delivery struct {
	ctx           context.Context
	config        *config.RelayConfig
	logID         string
	cacheFileName string
	claim         *journalClaim
}

// run tries until the journal is delivered or parked, the attempts are used up
// or the context is cancelled.
func (s *delivery) run() {
	slog.Info("Beginning persistent flush attempts.", "log_id", s.logID, "file", s.cacheFileName)
	// Pre-connect splay (0–1s) so many concurrently-completing sessions don't
	// all hit the upstream in lockstep when it comes back online. Per-session
	// backoff already jitters; this addresses synchronized first attempts.
	if err := sleepWithContext(s.ctx, time.Duration(rand.Int64N(int64(time.Second)))); err != nil {
		return
	}
	for attempt := 0; s.config.ReconnectAttempts == -1 || attempt < s.config.ReconnectAttempts; attempt++ {
		select {
		case <-s.ctx.Done():
			slog.Info("Relay session cancelled, stopping flush attempts", "log_id", s.logID)
			return
		default:
		}

		proc, err := dialUpstream(s.ctx, s.config)
		if err != nil {
			slog.Warn("Upstream connection attempt failed", "log_id", s.logID, "error", err)
			if !s.waitBeforeRetry(attempt) {
				return
			}
			continue
		}

		// Connection successful, now flush the file. Protocol operations use
		// context-aware reads/writes, so shutdown can interrupt stalled upstream I/O.
		slog.Info("Upstream connection successful, flushing cache.", "log_id", s.logID, "file", s.cacheFileName)
		err = s.deliver(proc)
		if journalGone(s.cacheFileName, err) {
			slog.Warn("Relay journal is no longer there to deliver; another process moved or removed it",
				"log_id", s.logID, "file", s.cacheFileName, "error", err)
			return
		}
		if err != nil {
			// If ctx was cancelled, the error is expected (we closed the conn).
			if s.ctx.Err() != nil {
				slog.Info("Relay flush aborted due to session cancellation", "log_id", s.logID)
				return
			}
			// A definitive refusal ends the loop. With the default
			// reconnect_attempts of -1 there is no other exit, so without this
			// the daemon reconnects and replays a session the upstream has
			// already refused for as long as the process lives.
			// Conformance: docs/logsrvd-reference/ RELAY-049.
			if errors.Is(err, ErrUpstreamRejected) {
				return // parked by deliver
			}
			slog.Error("Failed during cache flush, will retry.", "log_id", s.logID, "error", err)
			// Back off here too, not only on the connect branch. A flush that
			// fails after the connect succeeded — upstream error or abort, a
			// mid-replay EOF, an operation timeout, or the cache file failing to
			// open — is just as permanent as a refused connect, and with the
			// default reconnect_attempts of -1 this loop never ends. Falling
			// straight through re-connected and re-sent the entire session as
			// fast as the round trip allowed: hundreds of upstream connections
			// and full replays per second, one slog.Error each, until the local
			// disk filled. C never does this. A post-connect failure there is
			// not even re-queued in the running process (logsrvd/logsrvd.c:
			// 108-111 re-queues only from CONNECTING), and anything that is
			// re-queued waits relay.retry_interval — 30s by default
			// (logsrvd/logsrvd_queue.c:194-196, logsrvd/logsrvd_conf.c:1642).
			// Conformance: docs/logsrvd-reference/ RELAY-044, RELAY-049.
			if !s.waitBeforeRetry(attempt) {
				return
			}
			continue
		}
		slog.Info("Cache flush successful. Relay session finished.", "log_id", s.logID)
		return
	}

	if s.config.ReconnectAttempts != -1 {
		slog.Error("Relay session has exhausted all reconnect attempts. The cached log remains on disk.", "log_id", s.logID, "attempts", s.config.ReconnectAttempts)
	}
}

// deliver makes one delivery attempt over proc, which it closes, holding the
// journal's lock for as long as the attempt lasts. A journal the upstream
// refuses is parked before the lock is given up.
func (s *delivery) deliver(proc protocol.Processor) error {
	if err := s.claim.relock(s.cacheFileName); err != nil {
		_ = proc.Close() // nothing was sent over it
		return err
	}
	defer s.claim.unlock()
	err := flushAndClose(s.ctx, proc, s.cacheFileName, s.config)
	if errors.Is(err, ErrUpstreamRejected) && s.ctx.Err() == nil {
		deadLetter(s.cacheFileName, RejectedSuffix, err.Error())
	}
	return err
}

// waitBeforeRetry sleeps for the backoff belonging to the attempt that just
// failed, and reports whether the caller should try again. It returns false only
// when the session context was cancelled during the wait (server shutdown), in
// which case the caller must stop — the cache file stays on disk for startup
// orphan recovery.
//
// Every failed flush attempt goes through here, whatever it failed at, so no
// error path can re-loop without a delay. See the RELAY-044 note in run.
func (s *delivery) waitBeforeRetry(attempt int) bool {
	backoff := logsrvclient.Backoff(attempt, s.config.MaxReconnectInterval)
	slog.Info("Waiting before next upstream attempt", "log_id", s.logID, "duration", backoff)
	select {
	case <-s.ctx.Done():
		slog.Info("Relay session cancelled during backoff", "log_id", s.logID)
		return false
	case <-time.After(backoff):
		return true
	}
}
