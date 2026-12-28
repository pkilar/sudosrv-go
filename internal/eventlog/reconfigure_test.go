// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/reconfigure_test.go
package eventlog

import (
	"bufio"
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	concurrentWriters = 16
	eventsPerWriter   = 100
	reconfigurations  = 200
)

// commandPattern finds the number logWhile gives each event.
var commandPattern = regexp.MustCompile(`COMMAND=/bin/event-(\d+-\d+)\b`)

// logWhile logs numbered events from many goroutines, each at least
// eventsPerWriter of them and for as long as reconfigure runs, and returns the
// numbers logged.
func logWhile(l *Logger, reconfigure func()) []string {
	var (
		wg      sync.WaitGroup
		done    atomic.Bool
		numbers [concurrentWriters][]string
	)
	for w := range concurrentWriters {
		wg.Go(func() {
			for i := 0; i < eventsPerWriter || !done.Load(); i++ {
				n := fmt.Sprintf("%d-%d", w, i)
				l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: "/bin/event-" + n})
				numbers[w] = append(numbers[w], n)
			}
		})
	}
	reconfigure()
	done.Store(true)
	wg.Wait()

	var all []string
	for _, n := range numbers {
		all = append(all, n...)
	}
	return all
}

// expectExactlyOnce fails unless records holds each of numbers once and nothing
// else.
func expectExactlyOnce(t *testing.T, records, numbers []string) {
	t.Helper()
	seen := map[string]int{}
	for _, record := range records {
		match := commandPattern.FindStringSubmatch(record)
		if match == nil {
			t.Fatalf("unexpected record %q", record)
		}
		seen[match[1]]++
	}
	var lost, repeated int
	for _, n := range numbers {
		switch {
		case seen[n] == 0:
			lost++
		case seen[n] > 1:
			repeated++
		}
	}
	if lost > 0 || repeated > 0 || len(records) != len(numbers) {
		t.Errorf("logged %d events, found %d records: %d lost, %d repeated", len(numbers), len(records), lost, repeated)
	}
}

func linesOf(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = f.Close() }()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return lines
}

func TestReconfiguringBetweenLogfilesLosesNoEvent(t *testing.T) {
	first := filepath.Join(t.TempDir(), "first.log")
	second := filepath.Join(t.TempDir(), "second.log")
	l := &Logger{}
	if err := l.Configure(logfileSettings(first)); err != nil {
		t.Fatalf("Configure: %v", err)
	}

	logged := logWhile(l, func() {
		for i := range reconfigurations {
			path := []string{second, first}[i%2]
			if err := l.Configure(logfileSettings(path)); err != nil {
				t.Errorf("Configure: %v", err)
				return
			}
		}
	})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	expectExactlyOnce(t, append(linesOf(t, first), linesOf(t, second)...), logged)
}

// socketPath returns a path short enough for a unix socket.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ev")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "log")
}

// datagramDaemon is a syslog daemon on a local datagram socket. Its stop
// function closes it and returns the datagrams it received.
func datagramDaemon(t *testing.T, path string) (stop func(last *syslogSink) []string) {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const end = "end of test"
	received := make(chan []string, 1)
	go func() {
		var got []string
		buf := make([]byte, 1<<16)
		for {
			n, err := conn.Read(buf)
			if err != nil || strings.Contains(string(buf[:n]), end) {
				received <- got
				return
			}
			got = append(got, string(buf[:n]))
		}
	}()
	return func(last *syslogSink) []string {
		t.Helper()
		if err := last.write(int(syslog.LOG_INFO), "alice", end, time.Time{}, true, 10*time.Second); err != nil {
			t.Fatalf("writing the end marker: %v", err)
		}
		got := <-received
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		return got
	}
}

// syslogTo returns a sink for the daemon at path.
func syslogTo(network, path string) *syslogSink {
	s := newSyslogSink(syslog.LOG_AUTHPRIV, DefaultSyslogMaxLen)
	s.addrs = []syslogAddr{{network: network, path: path}}
	return s
}

// sudoLines installs a sink the way Commit does, with every class enabled.
func sudoLines(s sink) *activeSink {
	return &activeSink{sink: s, format: FormatSudo, logExit: true, priority: map[EventType]int{
		Accept: int(syslog.LOG_NOTICE), Exit: int(syslog.LOG_NOTICE),
		Reject: int(syslog.LOG_ALERT), Alert: int(syslog.LOG_ALERT),
	}}
}

func TestReconfiguringSyslogLosesNoEvent(t *testing.T) {
	path := socketPath(t)
	stop := datagramDaemon(t, path)
	l := &Logger{}
	l.replace(sudoLines(syslogTo("unixgram", path)))

	logged := logWhile(l, func() {
		for range reconfigurations {
			(&Pending{logger: l, next: sudoLines(syslogTo("unixgram", path))}).Commit()
		}
	})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	last := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = last.close() })
	expectExactlyOnce(t, stop(last), logged)
}

// A local daemon's message is framed as log/syslog framed it.
func TestSyslogMessageFraming(t *testing.T) {
	path := socketPath(t)
	stop := datagramDaemon(t, path)
	s := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = s.close() })
	l := &Logger{}
	l.replace(sudoLines(s))
	l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: "/bin/id"})

	got := stop(s)
	// <85> is authpriv.notice.
	want := regexp.MustCompile(`^<85>[A-Z][a-z]{2} [ 123]\d \d\d:\d\d:\d\d sudo\[` +
		fmt.Sprint(os.Getpid()) + `\]:    alice : COMMAND=/bin/id\n$`)
	if len(got) != 1 || !want.MatchString(got[0]) {
		t.Errorf("got %q, want one message matching %s", got, want)
	}
}

func TestSyslogReconnectsAfterTheDaemonRestarts(t *testing.T) {
	path := socketPath(t)
	s := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = s.close() })
	l := &Logger{}
	l.replace(sudoLines(s))

	for _, command := range []string{"/bin/before", "/bin/after"} {
		stop := datagramDaemon(t, path)
		l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: command})
		if got := stop(s); len(got) != 1 || !strings.Contains(got[0], "COMMAND="+command) {
			t.Fatalf("daemon received %q, want the record of %s", got, command)
		}
		// Closing a unixgram listener leaves its path behind.
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatalf("Remove: %v", err)
		}
	}
}

// gateSink holds every write until release is closed, and notes a write that
// finished on a sink already closed.
type gateSink struct {
	entered chan struct{}
	release chan struct{}
	closed  atomic.Bool
	written atomic.Int32
}

func (s *gateSink) write(int, string, string, time.Time, bool, time.Duration) error {
	s.entered <- struct{}{}
	<-s.release
	if !s.closed.Load() {
		s.written.Add(1)
	}
	return nil
}

// A held write cannot be interrupted.
func (s *gateSink) abandon() {}

func (s *gateSink) close() error {
	s.closed.Store(true)
	return nil
}

// awaitReconfiguration returns once a reconfiguration is waiting for the writes
// in flight, and fails if it finished instead.
func awaitReconfiguration(t *testing.T, l *Logger, finished <-chan struct{}) {
	t.Helper()
	// A reconfiguration holds this until the sink it replaced is done with.
	for l.reconfiguring.TryLock() {
		l.reconfiguring.Unlock()
		select {
		case <-finished:
			t.Fatal("reconfiguration finished while a write was in flight")
		case <-t.Context().Done():
			t.Fatal("test ended")
		default:
			runtime.Gosched()
		}
	}
}

func TestReplacedSinkIsClosedOnlyAfterWritesInFlight(t *testing.T) {
	for name, reconfigure := range map[string]func(*testing.T, *Logger){
		"commit": func(t *testing.T, l *Logger) {
			if err := l.Configure(Settings{Type: TypeNone}); err != nil {
				t.Errorf("Configure: %v", err)
			}
		},
		"close": func(t *testing.T, l *Logger) {
			if err := l.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			gate := &gateSink{entered: make(chan struct{}), release: make(chan struct{})}
			l := &Logger{}
			l.replace(sudoLines(gate))

			var wg sync.WaitGroup
			wg.Go(func() { l.Log(&Event{Type: Accept, Command: "/bin/id"}) })
			<-gate.entered
			finished := make(chan struct{})
			wg.Go(func() {
				defer close(finished)
				reconfigure(t, l)
			})
			awaitReconfiguration(t, l, finished)
			if gate.closed.Load() {
				t.Error("sink closed while a write was in flight")
			}
			close(gate.release)
			wg.Wait()
			if written := gate.written.Load(); written != 1 || !gate.closed.Load() {
				t.Errorf("written = %d, closed = %t, want the write finished and then the sink closed", written, gate.closed.Load())
			}
		})
	}
}

// stalledDaemon is a stream socket nothing is read from, unless the test
// accepts the connection itself.
func stalledDaemon(t *testing.T) (net.Listener, string) {
	t.Helper()
	path := socketPath(t)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, path
}

// largeEvent does not fit in a socket buffer.
func largeEvent() *Event {
	return &Event{Type: Accept, SubmitUser: "alice", Command: "/bin/env", RunEnv: []string{strings.Repeat("v", 8<<20)}}
}

// writeNow writes e as Log does, but hands back what went wrong.
func writeNow(l *Logger, e *Event) error {
	active, d := l.begin()
	defer active.end(d)
	return l.write(active, d, e)
}

// writing reports whether a Log call is inside the installed sink.
func writing(l *Logger) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	l.active.mu.Lock()
	defer l.active.mu.Unlock()
	for d := range l.active.pending {
		if d.writing {
			return true
		}
	}
	return false
}

// awaitWriter returns once a Log call is writing.
func awaitWriter(t *testing.T, l *Logger) {
	t.Helper()
	for !writing(l) {
		if t.Context().Err() != nil {
			t.Fatal("test ended")
		}
		runtime.Gosched()
	}
}

func TestReconfigurationDuringASlowWriteCompletes(t *testing.T) {
	listener, socket := stalledDaemon(t)
	l := &Logger{}
	l.replace(&activeSink{sink: syslogTo("unix", socket), format: FormatJSON, priority: map[EventType]int{Accept: 1}})
	logged := make(chan struct{})
	go func() {
		defer close(logged)
		l.Log(largeEvent())
	}()
	awaitWriter(t, l)

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		(&Pending{logger: l, next: sudoLines(&gateSink{})}).Commit()
	}()
	awaitReconfiguration(t, l, finished)

	// The daemon starts reading: the write finishes and nothing is lost.
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	record, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the record: %v", err)
	}
	if got := strings.Count(record, "v"); got < 8<<20 {
		t.Errorf("record arrived with %d of %d value bytes", got, 8<<20)
	}
	<-logged
	<-finished
}

// countingSink counts the writes that have reached the sink it wraps.
type countingSink struct {
	sink
	entered atomic.Int32
}

func (s *countingSink) write(pri int, submitUser, line string, when time.Time, breakable bool, timeout time.Duration) error {
	s.entered.Add(1)
	return s.sink.write(pri, submitUser, line, when, breakable, timeout)
}

// A daemon that never reads again holds neither the writers nor a
// reconfiguration for ever, however many writers are waiting their turn.
func TestStalledSyslogDoesNotHoldUpReconfiguration(t *testing.T) {
	captureDaemonLog(t) // the writers' records are 8 MiB each
	_, socket := stalledDaemon(t)
	path := filepath.Join(t.TempDir(), "after.log")
	const timeout = 500 * time.Millisecond
	l := &Logger{writeTimeout: timeout}
	stalled := &countingSink{sink: syslogTo("unix", socket)}
	l.replace(&activeSink{sink: stalled, format: FormatJSON, priority: map[EventType]int{Accept: 1}})

	const writers = 16
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() { l.Log(largeEvent()) })
	}
	// Every writer is inside the sink, holding off the reconfiguration.
	for stalled.entered.Load() < writers {
		if t.Context().Err() != nil {
			t.Fatal("test ended")
		}
		runtime.Gosched()
	}
	start := time.Now()
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	// Far less than one timeout for each writer in turn.
	if waited := time.Since(start); waited > writers*timeout/4 {
		t.Errorf("reconfiguration took %v with a timeout of %v", waited, timeout)
	}
	logCommand(l, "/bin/after")
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := commandsIn(t, path); !strings.Contains(got, "/bin/after") {
		t.Errorf("event after the reconfiguration is missing from %q", got)
	}
}

// A datagram socket with a full queue blocks too.
func TestSyslogWriteGivesUpAtTheDeadline(t *testing.T) {
	path := socketPath(t)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = s.close() })

	for range 100_000 {
		err = s.write(int(syslog.LOG_INFO), "alice", "COMMAND=/bin/id", time.Time{}, true, 100*time.Millisecond)
		if err != nil {
			break
		}
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got %v, want a deadline error once the queue is full", err)
	}
}

// A lock another process keeps does not cost the record, nor hold up a
// reconfiguration.
func TestLogfileLockedElsewhereStillGetsTheRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{writeTimeout: 100 * time.Millisecond}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	holder, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("Flock: %v", err)
	}

	err = writeNow(l, &Event{Type: Accept, Command: "/bin/locked-out"})
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("got %v, want the lock failure reported", err)
	}
	if err := l.Configure(Settings{Type: TypeNone}); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if got := commandsIn(t, path); !strings.Contains(got, "/bin/locked-out") {
		t.Errorf("record missing from %q", got)
	}
}

// A lock released in time is waited for, so the record is written under it.
func TestLogfileWaitsForTheLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	holder, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("Flock: %v", err)
	}

	written := make(chan error, 1)
	go func() {
		err := writeNow(l, &Event{Type: Accept, Command: "/bin/waited"})
		written <- err
	}()
	awaitWriter(t, l)
	if got := commandsIn(t, path); got != "" {
		t.Errorf("written while the lock was held elsewhere: %q", got)
	}
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("Flock: %v", err)
	}
	if err := <-written; err != nil {
		t.Errorf("write: %v", err)
	}
	if got := commandsIn(t, path); !strings.Contains(got, "/bin/waited") {
		t.Errorf("record missing from %q", got)
	}
}
