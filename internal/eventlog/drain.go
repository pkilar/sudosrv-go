// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/drain.go
package eventlog

import (
	"cmp"
	"crypto/sha256"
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
// up together, and each is reported in the daemon's log. A write that cannot be
// interrupted, as to a file on a hung mount, gets DrainGrace more and is then
// reported in its stead and left behind.
//
// The reporting is bounded too, since the daemon's log may be as slow as the
// destination that failed: DrainReportTimeout after those two have passed, what
// has not been reported is only counted, in one last line. Replacing or closing
// a destination therefore takes DrainTimeout, DrainGrace and DrainReportTimeout
// at most, whatever either of them does.
const (
	DrainTimeout       = sinkWriteTimeout
	DrainGrace         = time.Second
	DrainReportTimeout = 5 * time.Second
)

// The other budget of a drain's reports: how many bytes of records they carry in
// full. Past it each event is reported in a short line, with a digest of the
// record to match it by, in which no field of the client's is longer than
// shortReportField.
const (
	drainReportBytes = 4 << 20
	shortReportField = 256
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
	submitHost string
	tsid       string
	when       time.Time
	record     string
	command    string
	argv       []string

	writing   bool // inside sink.write
	delivered bool // there is nothing to report
	reported  bool // its report has been made, or it has been counted as not made
	stuck     bool // given up while its write had not returned
	done      bool // and the report that followed has been made
}

// prepare makes a ready to take events. The caller holds mu.
func (a *activeSink) prepare() {
	if a.pending != nil {
		return
	}
	a.pending = map[*delivery]struct{}{}
	a.turn = make(chan struct{}, 1)
	a.expired = make(chan struct{})
	a.progress = make(chan struct{}, 1)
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
	active.prepare()
	active.pending[d] = struct{}{}
	return active, d
}

func (a *activeSink) end(d *delivery) {
	a.mu.Lock()
	delete(a.pending, d)
	a.mu.Unlock()
	a.writers.Done()
}

// giveUpStuck gives up the events whose write has not returned, and returns
// those it had not given up before.
func (a *activeSink) giveUpStuck() (found []*delivery) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for d := range a.pending {
		if d.writing && !d.stuck {
			d.stuck = true
			found = append(found, d)
		}
	}
	return found
}

// settled reports whether all that is left of the events are writes that have
// been given up and reported, and how many those are.
func (a *activeSink) settled() (stuck int, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for d := range a.pending {
		if !d.done {
			return 0, false
		}
	}
	return len(a.pending), len(a.pending) > 0
}

// claim takes on the report of d, unless that has been seen to already. full
// says whether it is to carry the record, which during a drain depends on what
// the reports before it have left of the budget.
func (a *activeSink) claim(d *delivery) (event delivery, full, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if d.reported {
		return delivery{}, false, false
	}
	d.reported = true
	// Nothing is counted before a drain, so until then every report is full.
	full = a.reportedBytes < drainReportBytes
	if a.draining && full {
		a.reportedBytes += min(len(d.record), maxReportedRecord) + min(len(d.submitUser), maxReportedRecord)
	}
	return *d, full, true
}

// expire ends the reporting of a drain, and returns how many events are left
// that will not be reported.
func (a *activeSink) expire() (unreported int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.expired)
	for d := range a.pending {
		if !d.reported && !d.delivered {
			d.reported = true
			unreported++
		}
	}
	return unreported
}

// report writes an event that did not reach the destination of a to the daemon's
// log, unless that has been seen to already. The reports of one sink are made
// one at a time, so that when a drain's time to report is up no more than one of
// them stands ahead of the line that says how many were not made.
func (l *Logger) report(a *activeSink, d *delivery, cause error) {
	select {
	case a.turn <- struct{}{}:
	case <-a.expired:
		return // it has been counted
	}
	defer func() { <-a.turn }()

	switch event, full, ok := a.claim(d); {
	case !ok:
	case full:
		l.reportUndelivered(event, cause)
	default:
		l.reportInShort(event, cause)
	}
}

// reportStuck reports an event whose write has not returned.
func (l *Logger) reportStuck(a *activeSink, d *delivery) {
	l.report(a, d, errWriteNotReturned)
	a.mu.Lock()
	d.done = true
	a.mu.Unlock()
	select {
	case a.progress <- struct{}{}:
	default: // retire has been told and has not looked yet
	}
}

// sayBy runs say, which writes to the daemon's log, and waits for it until
// deadline: a log that takes nothing holds no one for longer.
func sayBy(deadline time.Time, say func()) {
	said := make(chan struct{})
	go func() {
		defer close(said)
		say()
	}()
	timeout := time.NewTimer(time.Until(deadline))
	defer timeout.Stop()
	select {
	case <-said:
	case <-timeout.C:
	}
}

// retire sees the events on their way to a, which has been replaced, to an end,
// and closes its sink. It returns within bound, DrainGrace and the time a drain
// has to report, whatever the destination and the daemon's log do.
func (l *Logger) retire(a *activeSink, bound time.Duration) error {
	if a == nil || a.sink == nil {
		return nil
	}
	a.mu.Lock()
	a.prepare()
	a.draining = true
	a.mu.Unlock()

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

	a.sink.abandon()
	// Part of the time to report is kept for the line that closes it.
	allowed := cmp.Or(l.reportTimeout, DrainReportTimeout)
	lastWord := allowed / 5
	end := time.Now().Add(DrainGrace + allowed)
	expiry := time.NewTimer(time.Until(end.Add(-lastWord)))
	defer expiry.Stop()
	sayBy(time.Now().Add(lastWord), func() {
		slog.Warn("Event log: the destination being replaced or closed did not take its events in time; giving them up",
			"timeout", bound)
	})

	// Should the writes ever return, the sink is closed then.
	leaveOpen := func() {
		go func() {
			<-drained
			if err := a.sink.close(); err != nil {
				slog.Warn("Event log: closing the previous sink failed", "error", err)
			}
		}()
	}
	sweep := time.NewTimer(DrainGrace)
	defer sweep.Stop()
	for {
		select {
		case <-drained:
			return a.sink.close()
		case <-sweep.C:
			for _, d := range a.giveUpStuck() {
				go l.reportStuck(a, d)
			}
			sweep.Reset(DrainGrace)
		case <-a.progress:
		case <-expiry.C:
			if n := a.expire(); n > 0 {
				l.failures.Add(uint64(n))
				sayBy(end, func() {
					slog.Error("Event log: events that could not be delivered were not reported either, for lack of time",
						"events", n, "time_allowed", allowed)
				})
			}
			leaveOpen()
			return fmt.Errorf("events were still being written or reported after %v; the sink was left open",
				bound+DrainGrace+allowed)
		}
		if n, ok := a.settled(); ok {
			leaveOpen()
			return fmt.Errorf("%d writes had not returned after %v; the sink was left open", n, bound+DrainGrace)
		}
	}
}

// reportUndelivered writes an event that did not reach its destination to the
// daemon's log, record and all. It is never rate limited: this is the only copy
// of the record.
func (l *Logger) reportUndelivered(d delivery, cause error) {
	l.failures.Add(1)
	slog.Error("Event log: an event could not be delivered",
		"error", cause, "event", d.eventType, "submituser", reported(EscapeInvalidUTF8(d.submitUser)), "tsid", d.tsid,
		"event_time", d.when.Format(time.RFC3339), "record", reported(d.record))
}

// reportInShort reports an event for which a drain has no room to repeat the
// record: who ran what and when, and the record's digest, by which a copy kept
// elsewhere can be matched to it.
func (l *Logger) reportInShort(d delivery, cause error) {
	l.failures.Add(1)
	short := func(s string) string { return cutTo(EscapeInvalidUTF8(s), shortReportField) }
	command := (&Event{Command: d.command, RunArgv: d.argv}).commandField()
	slog.Error("Event log: an event could not be delivered; its record is not repeated",
		"error", cause, "event", d.eventType, "event_time", d.when.Format(time.RFC3339),
		"submituser", short(d.submitUser), "submithost", short(d.submitHost), "tsid", short(d.tsid),
		"command", short(command), "record_sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(d.record))),
		"record_bytes", len(d.record))
}

// maxReportedRecord is how much of a record, or of the name beside it, goes into
// the daemon's log. A client can make either as large as a message, and while
// the destination is down every one of its events is reported. The command comes
// last in a sudo-format record, and the client's lists last in a json one, so
// those are what a cut takes, unless a field ahead of them is that long itself.
const maxReportedRecord = 64 << 10

// reported is s as a report carries it: whole, or cut between characters with
// its length.
func reported(s string) string { return cutTo(s, maxReportedRecord) }

// cutTo is s cut to at most limit bytes, between characters, with its length.
func cutTo(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return fmt.Sprintf("%s [cut: %d bytes in all]", s[:end], len(s))
}
