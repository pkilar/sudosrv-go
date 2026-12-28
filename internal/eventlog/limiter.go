// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/limiter.go
package eventlog

import (
	"sync"
	"time"
)

const (
	logBurst    = 10
	logInterval = time.Minute
)

// LogLimiter keeps a condition that can repeat without end, and that a peer may
// be able to provoke, from filling the daemon's log: it lets ten records a
// minute through and counts the rest. The zero value is ready to use.
type LogLimiter struct {
	mu         sync.Mutex
	since      time.Time // start of the current interval
	logged     int       // records let through in it
	suppressed int       // records held back since the last one let through
	now        func() time.Time
}

// Allow reports whether to write a record now. When it does, suppressed is the
// number held back since the previous one, which the record should carry.
func (l *LogLimiter) Allow() (suppressed int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	if t := now(); t.Sub(l.since) >= logInterval {
		l.since, l.logged = t, 0
	}
	if l.logged >= logBurst {
		l.suppressed++
		return 0, false
	}
	l.logged++
	suppressed, l.suppressed = l.suppressed, 0
	return suppressed, true
}
