// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// heldSink takes nothing until it is abandoned.
type heldSink struct{ abandonment }

func (s heldSink) write(int, string, string, time.Time, bool, time.Duration) error {
	<-s.abandoned
	return errAbandoned
}
func (heldSink) close() error { return nil }

// hungSink's writes do not heed abandon, as one to a hung mount, and return err
// once released.
type hungSink struct {
	release chan struct{}
	err     error
}

func (s hungSink) write(int, string, string, time.Time, bool, time.Duration) error {
	<-s.release
	return s.err
}
func (hungSink) abandon()     {}
func (hungSink) close() error { return nil }

// refusingSink fails every write at once.
type refusingSink struct{}

func (refusingSink) write(int, string, string, time.Time, bool, time.Duration) error {
	return errors.New("no space left on device")
}
func (refusingSink) abandon()     {}
func (refusingSink) close() error { return nil }

func loggerOn(s sink, format string) *Logger {
	l := &Logger{writeTimeout: 100 * time.Millisecond}
	l.active = &activeSink{sink: s, format: format, priority: map[EventType]int{Accept: 5}}
	return l
}

// daemonLog is a daemon log that takes delay for each record, and nothing at all
// while hung is open.
type daemonLog struct {
	syncBuffer
	delay time.Duration
	hung  chan struct{}
}

func (d *daemonLog) Write(p []byte) (int, error) {
	if d.hung != nil {
		<-d.hung
	}
	time.Sleep(d.delay) // the slowness under test
	return d.syncBuffer.Write(p)
}

func useDaemonLog(t *testing.T, d *daemonLog) {
	t.Helper()
	previous, output, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(d, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(output)
		log.SetFlags(flags)
	})
}

// logInFlight logs events, and returns once the sink has them all: none may be
// done with before the last has arrived.
func logInFlight(t *testing.T, l *Logger, events []*Event) *sync.WaitGroup {
	t.Helper()
	wg := &sync.WaitGroup{}
	active := l.active
	for _, e := range events {
		wg.Go(func() { l.Log(e) })
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		reached := 0
		active.mu.Lock()
		for d := range active.pending {
			if d.record != "" {
				reached++
			}
		}
		active.mu.Unlock()
		// Some may have been reported already, and be gone.
		if reached == len(events) {
			return wg
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d events reached the sink", reached, len(events))
		}
	}
}

func accepts(n int) []*Event {
	events := make([]*Event, n)
	for i := range events {
		events[i] = &Event{Type: Accept, SubmitUser: "u", SubmitHost: "h", Command: fmt.Sprintf("/bin/true%d", i)}
	}
	return events
}

// reportsIn splits what the daemon's log holds into the events reported and the
// number it says were not.
func reportsIn(t *testing.T, d *daemonLog) (reports []map[string]any, unreported int) {
	t.Helper()
	for _, entry := range d.entries(t) {
		msg, _ := entry["msg"].(string)
		switch {
		case strings.HasPrefix(msg, "Event log: an event could not be delivered"):
			reports = append(reports, entry)
		case strings.Contains(msg, "were not reported either"):
			n, ok := entry["events"].(float64)
			if !ok || unreported != 0 {
				t.Errorf("closing line %v after one for %d events", entry, unreported)
			}
			unreported = int(n)
		}
	}
	return reports, unreported
}

// A shutdown, and the replacing of a destination, end within the time to drain
// it and the time to report what it did not take, however slow the daemon's own
// log is; what was not reported is counted in one last line.
func TestSlowDaemonLogDoesNotHoldUpTheStop(t *testing.T) {
	stops := map[string]func(*Logger) error{"shutdown": (*Logger).Shutdown, "replacement": (*Logger).Close}
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			daemon := &daemonLog{delay: 5 * time.Millisecond}
			useDaemonLog(t, daemon)
			l := loggerOn(heldSink{newAbandonment()}, FormatSudo)
			l.reportTimeout = 500 * time.Millisecond
			const events = 1000
			wg := logInFlight(t, l, accepts(events))

			start := time.Now()
			err := stop(l)
			took := time.Since(start)
			if limit := l.writeTimeout + DrainGrace + l.reportTimeout + 300*time.Millisecond; took > limit {
				t.Errorf("took %v, want at most %v", took, limit)
			}
			if err == nil {
				t.Error("no error, though reports were cut short")
			}
			wg.Wait()

			reports, unreported := reportsIn(t, daemon)
			if len(reports) == 0 || unreported == 0 || len(reports)+unreported != events {
				t.Errorf("%d reported and %d counted as not, want both and %d in all", len(reports), unreported, events)
			}
			if got := l.WriteFailures(); got != events {
				t.Errorf("WriteFailures = %d, want %d", got, events)
			}
		})
	}
}

// Events that had failed before the stop, and still wait to be reported, are
// bounded and counted as those given up by it are.
func TestSlowDaemonLogDoesNotHoldUpTheStopWithEventsAlreadyFailed(t *testing.T) {
	daemon := &daemonLog{hung: make(chan struct{})}
	useDaemonLog(t, daemon)
	l := loggerOn(refusingSink{}, FormatSudo)
	l.reportTimeout = 500 * time.Millisecond
	// Nothing is reported until the log takes records again, so they all wait.
	const events = 500
	wg := logInFlight(t, l, accepts(events))
	daemon.delay = 5 * time.Millisecond
	close(daemon.hung)

	start := time.Now()
	_ = l.Shutdown()
	if took, limit := time.Since(start), l.writeTimeout+DrainGrace+l.reportTimeout+300*time.Millisecond; took > limit {
		t.Errorf("took %v, want at most %v", took, limit)
	}
	wg.Wait()
	reports, unreported := reportsIn(t, daemon)
	if unreported == 0 || len(reports)+unreported != events {
		t.Errorf("%d reported and %d counted as not, want some counted and %d in all", len(reports), unreported, events)
	}
}

// Events that arrive while the log is shutting down are reported as they come,
// and do not queue up in front of what the drain has to say.
func TestLateEventsDoNotCrowdOutTheClosingLine(t *testing.T) {
	daemon := &daemonLog{delay: 5 * time.Millisecond}
	useDaemonLog(t, daemon)
	l := loggerOn(heldSink{newAbandonment()}, FormatSudo)
	l.reportTimeout = 500 * time.Millisecond
	wg := logInFlight(t, l, accepts(500))

	var late sync.WaitGroup
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = l.Shutdown()
	}()
	for installed := false; !installed; time.Sleep(time.Millisecond) {
		l.mu.RLock()
		_, installed = l.active.sink.(shutDownSink)
		l.mu.RUnlock()
	}
	for _, e := range accepts(600) {
		late.Go(func() { l.Log(e) })
	}
	<-returned
	if _, unreported := reportsIn(t, daemon); unreported == 0 {
		t.Error("the closing line was not in the daemon log when Shutdown returned")
	}
	wg.Wait()
	late.Wait()
}

// A daemon log that takes nothing at all does not hold up the stop either.
func TestHungDaemonLogDoesNotHoldUpTheStop(t *testing.T) {
	sinks := map[string]func() (sink, func()){
		"a destination that gives the events up": func() (sink, func()) {
			return heldSink{newAbandonment()}, func() {}
		},
		"writes that do not return": func() (sink, func()) {
			s := hungSink{release: make(chan struct{})}
			return s, func() { close(s.release) }
		},
	}
	for name, make_ := range sinks {
		t.Run(name, func(t *testing.T) {
			daemon := &daemonLog{hung: make(chan struct{})}
			useDaemonLog(t, daemon)
			dest, release := make_()
			l := loggerOn(dest, FormatSudo)
			l.reportTimeout = 500 * time.Millisecond
			active := l.active
			wg := logInFlight(t, l, accepts(20))
			defer func() {
				close(daemon.hung)
				release()
				wg.Wait()
			}()

			returned := make(chan error, 1)
			start := time.Now()
			go func() { returned <- l.Shutdown() }()
			limit := l.writeTimeout + DrainGrace + l.reportTimeout + 500*time.Millisecond
			select {
			case <-returned:
				if took := time.Since(start); took > limit {
					t.Errorf("Shutdown took %v, want at most %v", took, limit)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Shutdown did not return")
			}
			if _, ok := dest.(heldSink); !ok {
				return // the writes themselves still hold their callers
			}
			// Only the one whose report is under way is still held: those that
			// waited behind it have been counted, and go on.
			for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
				active.mu.Lock()
				held := len(active.pending)
				active.mu.Unlock()
				if held <= 1 {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d calls of Log are still held by the daemon's log", held)
				}
			}
		})
	}
}

// What a drain writes into the daemon's log is bounded: past a budget of records
// repeated in full, each event is named in a short line with the digest of its
// record.
func TestDrainReportsRepeatRecordsUpToABudget(t *testing.T) {
	for _, format := range []string{FormatSudo, FormatJSON} {
		t.Run(format, func(t *testing.T) {
			daemon := &daemonLog{}
			useDaemonLog(t, daemon)
			l := loggerOn(heldSink{newAbandonment()}, format)
			const count = 100
			events := make([]*Event, count)
			digests := map[string]int{}
			for i := range events {
				long := strings.Repeat("h", 1000)
				events[i] = &Event{Type: Accept, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
					SubmitUser: fmt.Sprintf("user%d", i), SubmitHost: long, TSID: "id", Command: "/bin/echo",
					RunArgv: []string{"echo", fmt.Sprint(i), strings.Repeat("a", 96<<10)}}
				line := events[i].SudoLine()
				if format == FormatJSON {
					line = events[i].JSONLine()
				}
				digests[fmt.Sprintf("%x", sha256.Sum256([]byte(line)))] = i
			}
			wg := logInFlight(t, l, events)
			if err := l.Shutdown(); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			wg.Wait()

			reports, unreported := reportsIn(t, daemon)
			if len(reports) != count || unreported != 0 {
				t.Fatalf("%d reported, %d not; want all %d", len(reports), unreported, count)
			}
			full, short := 0, 0
			for _, r := range reports {
				if _, ok := r["record"]; ok {
					full++
					continue
				}
				short++
				digest, _ := r["record_sha256"].(string)
				i, ok := digests[digest]
				if !ok {
					t.Fatalf("digest %q is of no record", digest)
				}
				delete(digests, digest)
				if r["submituser"] != fmt.Sprintf("user%d", i) || r["event_time"] != "2026-01-02T03:04:05Z" || r["tsid"] != "id" {
					t.Errorf("short report %v of event %d", r, i)
				}
				command, _ := r["command"].(string)
				if !strings.HasPrefix(command, fmt.Sprintf("/bin/echo %d aaa", i)) || len(command) > shortReportField+40 {
					t.Errorf("command of event %d reported as %d bytes: %.80q", i, len(command), command)
				}
				if host, _ := r["submithost"].(string); !strings.HasPrefix(host, "hhh") || len(host) > shortReportField+40 {
					t.Errorf("submithost reported as %d bytes", len(host))
				}
			}
			if want := drainReportBytes/maxReportedRecord + 1; full > want || full < want-2 || short != count-full {
				t.Errorf("%d in full and %d short, want about %d in full", full, short, want)
			}
			if got, limit := daemon.buf.Len(), drainReportBytes+256<<10+count*2048; got > limit {
				t.Errorf("the daemon log took %d bytes, want at most %d", got, limit)
			}
		})
	}
}

// While no destination is being drained, every event that fails is reported with
// its record, however many there are.
func TestReportsOutsideADrainCarryEveryRecord(t *testing.T) {
	daemon := &daemonLog{}
	useDaemonLog(t, daemon)
	l := loggerOn(refusingSink{}, FormatSudo)
	const count = 2 * drainReportBytes / maxReportedRecord
	for range count {
		l.Log(&Event{Type: Accept, SubmitUser: "u", Command: strings.Repeat("a", maxReportedRecord)})
	}
	reports, unreported := reportsIn(t, daemon)
	if len(reports) != count || unreported != 0 {
		t.Fatalf("%d reported, %d not; want all %d", len(reports), unreported, count)
	}
	for i, r := range reports {
		if record, _ := r["record"].(string); len(record) < maxReportedRecord {
			t.Fatalf("report %d carries %d bytes of its record", i, len(record))
		}
	}
}

// An event whose write was given up as stuck is reported then, and not again
// when the write returns.
func TestStuckEventIsReportedOnce(t *testing.T) {
	for name, result := range map[string]error{"returns an error": errors.New("late"), "succeeds late": nil} {
		t.Run(name, func(t *testing.T) {
			daemon := &daemonLog{}
			useDaemonLog(t, daemon)
			s := hungSink{release: make(chan struct{}), err: result}
			l := loggerOn(s, FormatSudo)
			wg := logInFlight(t, l, accepts(3))
			err := l.Shutdown()
			if err == nil || !strings.Contains(err.Error(), "3 writes had not returned") {
				t.Errorf("Shutdown = %v, want it to say 3 writes had not returned", err)
			}
			close(s.release)
			wg.Wait()
			reports, unreported := reportsIn(t, daemon)
			if len(reports) != 3 || unreported != 0 {
				t.Errorf("%d reported, %d not; want each of 3 once: %v", len(reports), unreported, reports)
			}
			if got := l.WriteFailures(); got != 3 {
				t.Errorf("WriteFailures = %d, want 3", got)
			}
		})
	}
}

// Nothing is written to a destination once it has been abandoned: the events are
// reported as not delivered, which they must then not be.
func TestAbandonedLogfileIsNotWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.log")
	s, err := newFileSink(path, "", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	s.abandon()
	for range 100 { // the turn and the abandonment are both ready: either may be taken
		if err := s.write(5, "u", "line", time.Now(), true, time.Second); !errors.Is(err, errAbandoned) {
			t.Fatalf("write = %v, want errAbandoned", err)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Errorf("the logfile holds %d bytes (%v)", info.Size(), err)
	}
}

func TestAbandonedSyslogSinkDoesNotDial(t *testing.T) {
	path := socketPath(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	s := newSyslogSink(0, 0)
	s.addrs = []syslogAddr{{network: "unix", path: path}}
	s.abandon()
	for range 100 {
		if err := s.write(5, "u", "line", time.Now(), true, time.Second); !errors.Is(err, errAbandoned) {
			t.Fatalf("write = %v, want errAbandoned", err)
		}
	}
	if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		_ = conn.Close()
		t.Error("the daemon was dialled for an abandoned sink")
	}
}

// tricklingConn takes a byte of each write before its deadline, and abandons the
// sink at the first.
type tricklingConn struct {
	net.Conn
	writes  int
	abandon func()
}

func (c *tricklingConn) SetWriteDeadline(time.Time) error { return nil }

func (c *tricklingConn) Write([]byte) (int, error) {
	if c.writes++; c.writes == 1 && c.abandon != nil {
		c.abandon()
	}
	return 1, os.ErrDeadlineExceeded
}

func TestNothingMoreIsSentOnceAbandoned(t *testing.T) {
	gone := newAbandonment()
	gone.abandon()
	conn := &tricklingConn{}
	if err := writeWhileTaken(conn, []byte("message"), time.Second, gone.abandoned); !errors.Is(err, errAbandoned) || conn.writes != 0 {
		t.Errorf("abandoned before: %v after %d writes, want errAbandoned and none", err, conn.writes)
	}
	midway := newAbandonment()
	conn = &tricklingConn{abandon: midway.abandon}
	message := []byte(strings.Repeat("m", 64))
	if err := writeWhileTaken(conn, message, time.Second, midway.abandoned); !errors.Is(err, errAbandoned) || conn.writes != 1 {
		t.Errorf("abandoned midway: %v after %d writes, want errAbandoned and one", err, conn.writes)
	}
}

// What a cut takes from a report is the end of the command or of the client's
// lists: every other field of the record stands ahead of them.
func TestCutReportKeepsEveryOtherField(t *testing.T) {
	huge := strings.Repeat("a", maxReportedRecord)
	e := &Event{Type: Accept, Time: time.Now(), SubmitUser: "alice", SubmitHost: "host1", TTYName: "/dev/pts/7",
		RunChroot: "/jail", RunCwd: "/work", RunUser: "root", RunGroup: "wheel", TSID: "tsid1",
		Reason: "because", ExitValue: "3", Signal: "TERM", Command: "/bin/first",
		RunArgv: []string{"first", huge}, RunEnv: []string{huge}, SubmitEnv: []string{huge}}
	formats := map[string]struct {
		line string
		want []string
	}{
		FormatSudo: {e.SudoLine(), []string{"because", "HOST=host1", "TTY=pts/7", "CHROOT=/jail", "PWD=/work",
			"USER=root", "GROUP=wheel", "TSID=tsid1", "EXIT=3", "SIGNAL=TERM", "COMMAND=/bin/first aaa"}},
		FormatJSON: {e.JSONLine(), []string{"because", "alice", "host1", "/dev/pts/7", "/jail", "/work", "root",
			"wheel", "tsid1", `"exit_value":"3"`, "TERM", "/bin/first", `"runargv":["first","aaa`}},
	}
	for format, c := range formats {
		cut := reported(c.line)
		if !strings.Contains(cut, "[cut: ") {
			t.Fatalf("%s: the record was not cut", format)
		}
		for _, want := range c.want {
			if !strings.Contains(cut, want) {
				t.Errorf("%s: the cut record has lost %q", format, want)
			}
		}
	}
}
