// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/drain.go
package eventlog

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
	"unicode/utf8"
)

// How long replacing or closing the destination may take: a reload and a
// shutdown do both.
//
// While it is only being written to, a destination is waited for as long as it
// takes something within every sinkWriteTimeout, which loses nothing to a slow
// one but puts no bound on the whole. A destination on its way out therefore has
// one deadline for everything on its way to it at that moment, DrainTimeout.
// When it passes, the event being written and those waiting their turn are given
// up together, and each is reported in the daemon's log, record and all. A write
// that cannot be interrupted, as to a file on a hung mount, gets DrainGrace
// more and is then reported in its stead and left behind.
const (
	DrainTimeout = sinkWriteTimeout
	DrainGrace   = time.Second
)

// errAbandoned is what an event gets that was still on its way to a destination
// when the time to drain it ran out. It counts as a destination that has stalled.
var errAbandoned = fmt.Errorf("event not delivered: the destination was being replaced or closed "+
	"and its time to take the waiting events ran out: %w", os.ErrDeadlineExceeded)

var errWriteNotReturned = errors.New("the write did not return and was left behind; " +
	"the event may or may not be written")

// abandonment is how a sink is told that its time is up.
type abandonment struct{ abandoned chan struct{} }

func newAbandonment() abandonment { return abandonment{abandoned: make(chan struct{})} }

// abandon is called once at most, on a sink that no further event will reach.
func (a abandonment) abandon() { close(a.abandoned) }

func (a abandonment) isAbandoned() bool {
	select {
	case <-a.abandoned:
		return true
	default:
		return false
	}
}

// delivery is one event on its way to a sink. Its fields are guarded by the
// activeSink's mu.
type delivery struct {
	// What a report of the event says. Set before the write begins.
	eventType  EventType
	submitUser string
	tsid       string
	when       time.Time
	record     string

	writing  bool // inside sink.write
	reported bool // given up for stuck, and so not to be reported again
}

// begin returns the installed sink with a new event counted against it, or nil
// if events are discarded. The event must be ended with end, once it has been
// delivered or reported: until then the sink is not done with.
func (l *Logger) begin() (*activeSink, *delivery) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	active := l.active
	if active == nil || active.sink == nil {
		return nil, nil
	}
	// Only the installed sink is added to, and replacing it takes mu alone, so
	// whoever replaced it may wait for writers.
	active.writers.Add(1)
	d := &delivery{}
	active.mu.Lock()
	defer active.mu.Unlock()
	if active.pending == nil {
		active.pending = map[*delivery]struct{}{}
	}
	active.pending[d] = struct{}{}
	return active, d
}

func (a *activeSink) end(d *delivery) {
	a.mu.Lock()
	delete(a.pending, d)
	a.mu.Unlock()
	a.writers.Done()
}

// stuck gives up the events whose write has not returned, provided no others
// are left: ok is false while one is still being prepared or reported.
func (a *activeSink) stuck() (events []delivery, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for d := range a.pending {
		if !d.writing {
			return nil, false
		}
	}
	for d := range a.pending {
		d.reported = true
		events = append(events, *d)
	}
	return events, true
}

// retire sees the events on their way to a, which has been replaced, to an end,
// and closes its sink. It returns within bound and DrainGrace.
func (l *Logger) retire(a *activeSink, bound time.Duration) error {
	if a == nil || a.sink == nil {
		return nil
	}
	drained := make(chan struct{})
	go func() {
		a.writers.Wait()
		close(drained)
	}()
	deadline := time.NewTimer(bound)
	defer deadline.Stop()
	select {
	case <-drained:
		return a.sink.close()
	case <-deadline.C:
	}

	slog.Warn("Event log: the destination being replaced or closed did not take its events in time; giving them up",
		"timeout", bound)
	a.sink.abandon()
	for {
		select {
		case <-drained:
			return a.sink.close()
		case <-time.After(DrainGrace):
		}
		events, ok := a.stuck()
		if !ok {
			continue
		}
		for _, d := range events {
			l.reportUndelivered(d, errWriteNotReturned)
		}
		// Should the writes ever return, the sink is closed then.
		go func() {
			<-drained
			if err := a.sink.close(); err != nil {
				slog.Warn("Event log: closing the previous sink failed", "error", err)
			}
		}()
		return fmt.Errorf("%d writes had not returned after %v; the sink was left open", len(events), bound+DrainGrace)
	}
}

// reportUndelivered writes an event that did not reach its destination to the
// daemon's log. It is never rate limited: this is the only copy of the record.
func (l *Logger) reportUndelivered(d delivery, cause error) {
	l.failures.Add(1)
	slog.Error("Event log: an event could not be delivered",
		"error", cause, "event", d.eventType, "submituser", reported(EscapeInvalidUTF8(d.submitUser)), "tsid", d.tsid,
		"event_time", d.when.Format(time.RFC3339), "record", reported(d.record))
}

// maxReportedRecord is how much of a record, or of the name beside it, goes into
// the daemon's log. A client can make either as large as a message, and while
// the destination is down every one of its events is reported.
const maxReportedRecord = 64 << 10

// reported is s as a report carries it: whole, or cut between characters with
// its length.
func reported(s string) string {
	if len(s) <= maxReportedRecord {
		return s
	}
	end := maxReportedRecord
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return fmt.Sprintf("%s [cut: %d bytes in all]", s[:end], len(s))
}
