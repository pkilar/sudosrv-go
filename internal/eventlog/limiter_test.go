// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/limiter_test.go
package eventlog

import (
	"testing"
	"time"
)

func TestLogLimiterBoundsAFloodAndCountsWhatItHeldBack(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := &LogLimiter{now: func() time.Time { return clock }}

	allowed := 0
	for range 1000 {
		if suppressed, ok := l.Allow(); ok {
			allowed++
			if suppressed != 0 {
				t.Errorf("suppressed = %d during the first burst, want 0", suppressed)
			}
		}
	}
	if allowed != logBurst {
		t.Errorf("allowed %d of 1000 in one interval, want %d", allowed, logBurst)
	}

	clock = clock.Add(logInterval - time.Nanosecond)
	if _, ok := l.Allow(); ok {
		t.Error("allowed again before the interval was over")
	}

	clock = clock.Add(time.Nanosecond)
	suppressed, ok := l.Allow()
	if !ok || suppressed != 1000-logBurst+1 {
		t.Errorf("first record of the next interval: suppressed = %d, ok = %v; want %d, true",
			suppressed, ok, 1000-logBurst+1)
	}
	if suppressed, ok := l.Allow(); !ok || suppressed != 0 {
		t.Errorf("second record: suppressed = %d, ok = %v; want 0, true", suppressed, ok)
	}
}
