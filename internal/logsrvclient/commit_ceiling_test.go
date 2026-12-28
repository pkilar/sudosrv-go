// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/commit_ceiling_test.go

package logsrvclient

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/protocol"
)

// awaitUnderCeiling runs ReadCommitAtLeast for target, with the given ceiling on
// the whole wait, against a server that does what reply says.
func awaitUnderCeiling(t *testing.T, ceiling, timeout, target time.Duration, reply func(proc protocol.Processor, stop <-chan struct{})) (time.Duration, error) {
	t.Helper()
	addr := serveOnce(t, func(proc protocol.Processor, stop <-chan struct{}) {
		hello(proc)
		reply(proc, stop)
	})
	cfg := Config{ClientID: "t", UpstreamHost: addr, ConnectTimeout: 2 * time.Second, ResponseTimeout: timeout}
	proc, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = proc.Close() }()
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), closeCeilingKey{}, ceiling), 30*time.Second)
	defer cancel()
	started := time.Now()
	err = ReadCommitAtLeast(ctx, proc, cfg, target)
	if ctx.Err() != nil {
		t.Fatalf("still waiting after %v", time.Since(started))
	}
	return time.Since(started), err
}

// creep sends a commit_point later than the one before, again and again, every
// pause, none of them near an hour.
func creep(pause time.Duration) func(protocol.Processor, <-chan struct{}) {
	return func(proc protocol.Processor, stop <-chan struct{}) {
		for i := 1; ; i++ {
			if proc.WriteServerMessage(commitAt(time.Duration(i))) != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(pause):
			}
		}
	}
}

// Ever later commit points are progress, but do not earn a wait without end.
func TestReadCommitAtLeastDoesNotFollowACreepingServerForEver(t *testing.T) {
	const ceiling = 3 * stallTimeout
	for name, pause := range map[string]time.Duration{
		"four to a timeout": stallTimeout / 4,
		"as fast as it can": 0,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			waited, err := awaitUnderCeiling(t, ceiling, stallTimeout, time.Hour, creep(pause))
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrUpstreamRejected) {
				t.Fatalf("ReadCommitAtLeast = %v, want a timeout that keeps the session for another attempt", err)
			}
			if !strings.Contains(err.Error(), "no commit point covering the session") {
				t.Errorf("error %q does not say what was waited for", err)
			}
			if waited < ceiling {
				t.Errorf("gave up after %v, before the ceiling of %v", waited, ceiling)
			}
		})
	}
}

// A response_timeout longer than the ceiling is honoured instead.
func TestReadCommitAtLeastHonoursALongerResponseTimeout(t *testing.T) {
	const ceiling = 10 * time.Millisecond
	_, err := awaitUnderCeiling(t, ceiling, 20*time.Second, time.Second, func(proc protocol.Processor, stop <-chan struct{}) {
		select {
		case <-stop:
			return
		case <-time.After(10 * ceiling):
		}
		_ = proc.WriteServerMessage(commitAt(time.Second))
		<-stop
	})
	if err != nil {
		t.Errorf("ReadCommitAtLeast = %v, want nil", err)
	}
}
