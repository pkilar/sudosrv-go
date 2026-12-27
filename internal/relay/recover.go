// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/recover.go
package relay

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
)

// The relay's goroutines outlive the connections that started them, so the
// server's per-connection recover does not reach them: a panic in one would
// stop the daemon and every session in flight. Each recovers for itself,
// releases what it owns and leaves its journal on disk for orphan recovery. A
// recovered panic never retires or rewrites a journal.

// reportPanic logs and counts a panic recovered in a background task.
func reportPanic(r any, task string, attrs ...any) {
	metrics.Global.IncrementBackgroundPanics()
	slog.Error("Recovered from panic in relay background task", append([]any{
		"panic", r,
		"task", task,
		"background_panics", metrics.Global.GetBackgroundPanics(),
		"stack", string(debug.Stack()),
	}, attrs...)...)
}

// recoverTask contains a panic in the function that defers it. It must be
// deferred directly, or recover returns nil.
func recoverTask(task string, attrs ...any) {
	if r := recover(); r != nil {
		reportPanic(r, task, attrs...)
	}
}

// abandon ends a session whose runner panicked: nothing more is accepted for
// it, and the journal is sealed and left where it is.
func (s *Session) abandon() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.endWrite()
	if !journalHasFailed(s.cacheFileName) {
		noteWaiting(s.cacheFileName)
	}
	// The panic may have come from the journal itself.
	defer recoverTask("relay journal seal", "log_id", s.logID, "file", s.cacheFileName)
	if err := s.journal.close(); err != nil {
		slog.Error("Failed to seal relay journal", "log_id", s.logID, "error", err)
	}
}

// flushOrphan runs one recovery flush, turning a panic into its error so that
// the worker carries on with the remaining journals.
func flushOrphan(ctx context.Context, filePath string, cfg *config.RelayConfig) (err error) {
	defer func() {
		if r := recover(); r != nil {
			reportPanic(r, "orphan flush", "path", filePath)
			err = fmt.Errorf("panic while flushing orphaned file %s: %v", filePath, r)
		}
	}()
	return FlushOrphanedFile(ctx, filePath, cfg)
}

// flushAndClose replays one journal over proc and closes proc, also when the
// replay panics.
func flushAndClose(ctx context.Context, proc protocol.Processor, filePath string, cfg *config.RelayConfig) error {
	defer func() { _ = proc.Close() }()
	return flushFile(ctx, proc, filePath, cfg)
}

// dialerKey carries a replacement for connectToUpstream in a context. Only
// tests set it, to hand a flush an upstream that misbehaves.
type dialerKey struct{}

type dialFunc func(context.Context, *config.RelayConfig) (protocol.Processor, error)

// dialUpstream connects the flush phase to the upstream.
func dialUpstream(ctx context.Context, cfg *config.RelayConfig) (protocol.Processor, error) {
	if dial, ok := ctx.Value(dialerKey{}).(dialFunc); ok {
		return dial(ctx, cfg)
	}
	return connectToUpstream(ctx, cfg)
}
