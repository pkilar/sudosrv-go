// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/abandoned.go
package relay

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"sudosrv/internal/config"
	"sync"
	"time"
)

// A session whose client goes away without an ExitMessage is not complete, and
// the client may still resume it with a RestartMessage. Its journal is left
// unowned for a grace period. If nothing has resumed it by then, it is delivered
// like a journal found by orphan recovery, under the same rules: an I/O session
// is sent and parked (RELAY-042), an event-only one is sent and retired.

const (
	// The grace period is this many times relay.max_reconnect_interval, the
	// longest this relay itself waits between two tries at an interrupted
	// connection, and never less than minRestartGrace.
	restartGraceIntervals = 5
	minRestartGrace       = time.Minute
)

// graceKey carries a replacement for the grace period in a context. Only tests
// set it.
type graceKey struct{}

func restartGrace(ctx context.Context, cfg *config.RelayConfig) time.Duration {
	if d, ok := ctx.Value(graceKey{}).(time.Duration); ok {
		return d
	}
	interval := min(cfg.MaxReconnectInterval, math.MaxInt64/restartGraceIntervals)
	return max(restartGraceIntervals*interval, minRestartGrace)
}

// pendingGrace is one journal's running grace period.
type pendingGrace struct {
	timer     *time.Timer
	stopWatch func() bool
}

var graces = struct {
	sync.Mutex
	byJournal map[string]*pendingGrace
}{byJournal: map[string]*pendingGrace{}}

// awaitRestart starts the grace period of the unfinished journal at path,
// replacing one already running. Cancelling ctx drops it, which leaves the
// journal to the orphan recovery of the next start.
func awaitRestart(ctx context.Context, cfg *config.RelayConfig, logID, path string) {
	key := journalKey(path)
	after := restartGrace(ctx, cfg)

	graces.Lock()
	defer graces.Unlock()
	stopGraceLocked(key)
	g := &pendingGrace{}
	g.timer = time.AfterFunc(after, func() {
		if endGrace(key, g) {
			deliverAbandoned(ctx, cfg, logID, path)
		}
	})
	g.stopWatch = context.AfterFunc(ctx, func() { endGrace(key, g) })
	graces.byJournal[key] = g
}

// cancelGrace drops the grace period of a journal that was resumed.
func cancelGrace(path string) {
	graces.Lock()
	defer graces.Unlock()
	stopGraceLocked(journalKey(path))
}

// endGrace removes g, and reports false if it was already cancelled or replaced.
func endGrace(key string, g *pendingGrace) bool {
	graces.Lock()
	defer graces.Unlock()
	if graces.byJournal[key] != g {
		return false
	}
	stopGraceLocked(key)
	return true
}

func stopGraceLocked(key string) {
	if g, ok := graces.byJournal[key]; ok {
		g.timer.Stop()
		g.stopWatch()
		delete(graces.byJournal, key)
	}
}

// deliverAbandoned takes over a journal nothing resumed in time.
func deliverAbandoned(ctx context.Context, cfg *config.RelayConfig, logID, path string) {
	defer recoverTask("abandoned relay journal", "log_id", logID, "file", path)
	if ctx.Err() != nil {
		return
	}
	claim, err := claimJournal(path, 0)
	switch {
	case errors.Is(err, errJournalInUse):
		// A restart that has not got as far as cancelling this, or one that is
		// about to be refused. Look again later.
		awaitRestart(ctx, cfg, logID, path)
		return
	case errors.Is(err, fs.ErrNotExist):
		// Delivered or parked by another owner, unless another process is
		// trying it under its FlushingSuffix name.
		if _, statErr := os.Stat(path + FlushingSuffix); errors.Is(statErr, fs.ErrNotExist) {
			forgetWaiting(path)
		}
		return
	case err != nil:
		slog.Error("Could not claim abandoned relay journal; will try again", "log_id", logID, "file", path, "error", err)
		awaitRestart(ctx, cfg, logID, path)
		return
	}
	unfinished := unfinishedIO(path)
	claim.unlock()

	slog.Info("No restart within the grace period, delivering the unfinished session",
		"log_id", logID, "file", path)
	deliveries.add(&delivery{
		ctx: ctx, watch: ctx, config: cfg,
		logID: logID, path: path, claim: claim, done: claim.release,
		unfinished: unfinished,
	})
}
