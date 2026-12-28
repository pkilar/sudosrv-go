// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"log"
	"log/slog"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer that several goroutines may write to.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// entries returns what has been logged, one map per line.
func (b *syncBuffer) entries(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var entries []map[string]any
	for line := range strings.Lines(b.buf.String()) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("daemon log line %.200q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// captureDaemonLog collects the daemon's own log until the test ends. A test
// that uses it must not run in parallel.
func captureDaemonLog(t *testing.T) *syncBuffer {
	t.Helper()
	captured := &syncBuffer{}
	previous, output, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(captured, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		// SetDefault also points the log package at the handler.
		log.SetOutput(output)
		log.SetFlags(flags)
	})
	return captured
}

// slowDaemon is a syslog daemon that takes a datagram only every delay, but
// never stops. Its stop function returns what it took.
func slowDaemon(t *testing.T, path string, delay time.Duration) (stop func() []string) {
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
		// Larger than any datagram the socket takes: a short read would cut one.
		buf := make([]byte, 1<<20)
		for {
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) == end {
				received <- got
				return
			}
			got = append(got, string(buf[:n]))
			time.Sleep(delay) // the slowness under test
		}
	}()
	return func() []string {
		t.Helper()
		marker, err := net.Dial("unixgram", path)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() { _ = marker.Close() }()
		if _, err := marker.Write([]byte(end)); err != nil {
			t.Fatalf("writing the end marker: %v", err)
		}
		return <-received
	}
}

// recordOf joins the messages of user's record, without their prefixes.
func recordOf(user string, messages []string) string {
	var b strings.Builder
	for _, m := range messages {
		_, payload, _ := strings.Cut(strings.TrimSuffix(m, "\n"), "]: ")
		if part, ok := strings.CutPrefix(payload, syslogPrefix(user)); ok {
			b.WriteString(strings.TrimPrefix(part, continuationMarker))
		}
	}
	return b.String()
}

// The timeout is for a daemon that has stopped. One that is slow, but keeps
// taking messages, gets all of every record, however long the records take and
// however long an event waits behind another.
func TestSlowSyslogDaemonLosesNothing(t *testing.T) {
	logs := captureDaemonLog(t)
	path := socketPath(t)
	stop := slowDaemon(t, path, 2*time.Millisecond)
	const timeout = 500 * time.Millisecond
	sink := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = sink.close() })
	l := &Logger{writeTimeout: timeout}
	l.replace(sudoLines(sink))

	users := []string{"alice", "bob"}
	long := func() *Event {
		return &Event{Type: Accept, Command: "/bin/" + strings.Repeat("a", 1<<19)}
	}
	start := time.Now()
	var wg sync.WaitGroup
	for _, user := range users {
		wg.Go(func() {
			e := long()
			e.SubmitUser = user
			l.Log(e)
		})
	}
	wg.Wait()
	if took := time.Since(start); took <= 2*timeout {
		t.Fatalf("the records took %v, too little to test a timeout of %v", took, timeout)
	}

	messages := stop()
	want := long().SudoLine()
	for _, user := range users {
		if got := recordOf(user, messages); got != want {
			t.Errorf("%s: %d bytes of the record arrived, want %d, each once", user, len(got), len(want))
		}
	}
	if entries := logs.entries(t); len(entries) != 0 {
		t.Errorf("daemon logged %d entries, want none", len(entries))
	}
}

// A record sent whole over a stream may need longer than the timeout, and gets
// it as long as the daemon keeps reading.
func TestSlowStreamDaemonGetsAWholeRecordThatTakesLongerThanTheTimeout(t *testing.T) {
	logs := captureDaemonLog(t)
	listener, socket := stalledDaemon(t)
	const timeout = 500 * time.Millisecond
	sink := syslogTo("unix", socket)
	t.Cleanup(func() { _ = sink.close() })
	l := &Logger{writeTimeout: timeout}
	l.replace(&activeSink{sink: sink, format: FormatJSON, priority: map[EventType]int{Accept: 1}})

	received := make(chan string, 1)
	go func() {
		var record strings.Builder
		defer func() { received <- record.String() }()
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 1<<15)
		for !strings.HasSuffix(record.String(), "\n") {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			record.Write(buf[:n])
			time.Sleep(10 * time.Millisecond) // the slowness under test
		}
	}()

	const size = 4 << 20
	start := time.Now()
	l.Log(&Event{Type: Accept, Command: "/bin/env", RunEnv: []string{strings.Repeat("v", size)}})
	record := <-received
	if took := time.Since(start); took <= timeout {
		t.Fatalf("the record took %v, too little to test a timeout of %v", took, timeout)
	}
	if !strings.Contains(record, strings.Repeat("v", size)) || !strings.HasSuffix(record, "\n") {
		t.Errorf("record arrived incomplete: %d bytes", len(record))
	}
	if entries := logs.entries(t); len(entries) != 0 {
		t.Errorf("daemon logged %v, want nothing", entries[0]["error"])
	}
}

// Many sessions and reloads against a daemon that is slower than they are: every
// event arrives once.
func TestConcurrentEventsForASlowDaemonAllArriveOnce(t *testing.T) {
	logs := captureDaemonLog(t)
	path := socketPath(t)
	stop := slowDaemon(t, path, time.Millisecond)
	// The timeout is more than this daemon needs for everything that can be
	// queued ahead of a message: what replaced connections sent is taken first,
	// and meanwhile the new one, its send buffer full, gets nothing in.
	l := &Logger{writeTimeout: 5 * time.Second}
	l.replace(sudoLines(syslogTo("unixgram", path)))

	logged := logWhile(l, func() {
		for range 10 {
			(&Pending{logger: l, next: sudoLines(syslogTo("unixgram", path))}).Commit()
		}
	})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	expectExactlyOnce(t, stop(), logged)
	if entries := logs.entries(t); len(entries) != 0 {
		t.Errorf("daemon logged %d entries, want none", len(entries))
	}
}

// A daemon that has stopped holds the events that are waiting once, not one
// timeout each, so sessions, a reload and shutdown are not held up for long.
func TestStoppedSyslogDaemonReleasesEveryWaitingEventTogether(t *testing.T) {
	const (
		writers = 16
		timeout = 500 * time.Millisecond
	)
	datagrams := func(t *testing.T) *syslogSink {
		path := socketPath(t)
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
		if err != nil {
			t.Fatalf("ListenUnixgram: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return syslogTo("unixgram", path)
	}
	stream := func(t *testing.T) *syslogSink {
		_, socket := stalledDaemon(t)
		return syslogTo("unix", socket)
	}
	small := &Event{Type: Accept, Command: "/bin/" + strings.Repeat("a", 2000)}
	long := &Event{Type: Accept, Command: "/bin/" + strings.Repeat("a ", 1<<19)}

	destinations := map[string]struct {
		sink   func(*testing.T) *syslogSink
		format string
		event  *Event
	}{
		"datagram, many small records": {datagrams, FormatSudo, small},
		"datagram, split records":      {datagrams, FormatSudo, long},
		"stream, whole records": {stream, FormatJSON,
			&Event{Type: Accept, Command: "/bin/env", RunEnv: []string{strings.Repeat("v", 1<<20)}}},
		"stream, split records": {stream, FormatSudo, long},
	}
	reconfigurations := map[string]func(*testing.T, *Logger) error{
		"reload": func(t *testing.T, l *Logger) error {
			return l.Configure(logfileSettings(filepath.Join(t.TempDir(), "after.log")))
		},
		"shutdown": func(_ *testing.T, l *Logger) error { return l.Shutdown() },
	}
	for destination, d := range destinations {
		for name, reconfigure := range reconfigurations {
			t.Run(destination+"/"+name, func(t *testing.T) {
				captureDaemonLog(t)
				sink := &countingSink{sink: d.sink(t)}
				l := &Logger{writeTimeout: timeout}
				l.replace(&activeSink{sink: sink, format: d.format, priority: map[EventType]int{Accept: 1}})
				t.Cleanup(func() { _ = l.Close() })

				// Enough, one way or another, to fill the socket.
				perWriter := 1
				if d.event == small {
					perWriter = 200
				}
				var wg sync.WaitGroup
				for range writers {
					wg.Go(func() {
						for range perWriter {
							e := *d.event
							l.Log(&e)
							if sink.entered.Load() >= writers*int32(perWriter) {
								return
							}
						}
					})
				}
				for sink.entered.Load() < writers {
					if t.Context().Err() != nil {
						t.Fatal("test ended")
					}
					time.Sleep(time.Millisecond)
				}
				start := time.Now()
				if err := reconfigure(t, l); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if waited := time.Since(start); waited > writers*timeout/4 {
					t.Errorf("%s took %v with a timeout of %v", name, waited, timeout)
				}
				wg.Wait()
			})
		}
	}
}

// fillDatagramSocket sends until the daemon at sink, which is not reading, has
// no room left.
func fillDatagramSocket(t *testing.T, sink *syslogSink) {
	t.Helper()
	// A connection can run out of its own send buffer first, and the next one
	// gets further, so it is full when a new connection gets nothing in.
	sent := 0
	for range 100_000 {
		err := sink.write(int(syslog.LOG_INFO), "alice", "filling", time.Time{}, true, 50*time.Millisecond)
		switch {
		case err == nil:
			sent++
		case sent == 0:
			return
		default:
			sent = 0
		}
	}
	t.Fatal("the socket never filled")
}

// Giving the waiting events up is not giving the daemon up: the next one is
// tried, and arrives once the daemon reads again.
func TestSyslogDaemonIsTriedAgainAfterItStopped(t *testing.T) {
	logs := captureDaemonLog(t)
	path := socketPath(t)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sink := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = sink.close() })
	fillDatagramSocket(t, sink)
	l := &Logger{writeTimeout: 100 * time.Millisecond}
	l.replace(sudoLines(sink))
	l.Log(&Event{Type: Accept, Command: "/bin/while-stopped"})
	if got := len(logs.entries(t)); got != 1 {
		t.Fatalf("daemon log holds %d entries, want the event it could not deliver", got)
	}

	arrived := make(chan struct{})
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if strings.Contains(string(buf[:n]), "/bin/after") {
				close(arrived)
				return
			}
		}
	}()
	l.writeTimeout = 10 * time.Second
	l.Log(&Event{Type: Accept, Command: "/bin/after"})
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Error("the event after the daemon recovered did not arrive")
	}
}

// Running out of time says nothing about the size of a record, so it is not a
// reason to split one.
func TestRecordIsNotSplitWhenTimeRunsOut(t *testing.T) {
	tests := map[string]struct {
		connected bool
		timeout   time.Duration
	}{
		"dialling":          {false, time.Nanosecond},
		"writing":           {true, 50 * time.Millisecond},
		"expired on a open": {true, time.Nanosecond},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, socket := stalledDaemon(t)
			sink := syslogTo("unix", socket)
			t.Cleanup(func() { _ = sink.close() })
			if tt.connected {
				if err := sink.dial(10 * time.Second); err != nil {
					t.Fatalf("dial: %v", err)
				}
			}
			err := sink.write(int(syslog.LOG_INFO), "alice", strings.Repeat("v", 8<<20), time.Time{}, false, tt.timeout)
			if !stalled(err) {
				t.Fatalf("write = %.200v, want it to report that time ran out", err)
			}
			if strings.Contains(err.Error(), "messages sent") {
				t.Errorf("the record was split: %.200v", err)
			}
		})
	}
}

// What the destination would not take is not lost: the daemon's own log gets it,
// at ERROR, with the record.
func TestUndeliveredEventIsLoggedWithItsRecord(t *testing.T) {
	destinations := map[string]func(t *testing.T) sink{
		"no syslog daemon": func(t *testing.T) sink {
			return syslogTo("unixgram", socketPath(t))
		},
		"stopped syslog daemon": func(t *testing.T) sink {
			path := socketPath(t)
			conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
			if err != nil {
				t.Fatalf("ListenUnixgram: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			s := syslogTo("unixgram", path)
			t.Cleanup(func() { _ = s.close() })
			fillDatagramSocket(t, s)
			return s
		},
		"logfile that cannot be written": func(t *testing.T) sink {
			s, err := newFileSink(filepath.Join(t.TempDir(), "sudo.log"), "", 0o600)
			if err != nil {
				t.Fatalf("newFileSink: %v", err)
			}
			if err := s.f.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			return s
		},
		"logfile already closed": func(t *testing.T) sink {
			s, err := newFileSink(filepath.Join(t.TempDir(), "sudo.log"), "", 0o600)
			if err != nil {
				t.Fatalf("newFileSink: %v", err)
			}
			if err := s.close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			return s
		},
	}
	for name, destination := range destinations {
		for _, format := range []string{FormatSudo, FormatJSON} {
			t.Run(name+"/"+format, func(t *testing.T) {
				dest := destination(t)
				logs := captureDaemonLog(t)
				l := &Logger{writeTimeout: 100 * time.Millisecond}
				l.replace(&activeSink{sink: dest, format: format, priority: map[EventType]int{Reject: 1}})
				e := &Event{Type: Reject, SubmitUser: "alice", Command: "/bin/marker", Reason: "not allowed", TSID: "000001"}
				l.Log(e)

				entries := logs.entries(t)
				if len(entries) != 1 {
					t.Fatalf("daemon log holds %d entries, want 1: %v", len(entries), entries)
				}
				record := e.SudoLine()
				if format == FormatJSON {
					record = e.JSONLine()
				}
				for key, want := range map[string]string{
					"level": "ERROR", "record": record, "submituser": "alice", "tsid": "000001", "event": "reject",
				} {
					if got := entries[0][key]; got != want {
						t.Errorf("%s = %q, want %q", key, got, want)
					}
				}
			})
		}
	}
}

// A record that did arrive, though not as intended, is a warning, and is not
// repeated in the daemon's log.
func TestDeliveredButImperfectEventIsOnlyAWarning(t *testing.T) {
	logs := captureDaemonLog(t)
	path := socketPath(t)
	stop := slowDaemon(t, path, 0)
	sink := syslogTo("unixgram", path)
	t.Cleanup(func() { _ = sink.close() })
	l := &Logger{}
	l.replace(&activeSink{sink: sink, format: FormatJSON, priority: map[EventType]int{Accept: 1}})
	l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: "/bin/env", RunEnv: []string{strings.Repeat("v", 600_000)}})
	if messages := stop(); len(messages) < 2 {
		t.Fatalf("daemon got %d messages, want the record split", len(messages))
	}

	entries := logs.entries(t)
	if len(entries) != 1 {
		t.Fatalf("daemon log holds %d entries, want 1", len(entries))
	}
	if entries[0]["level"] != "WARN" || entries[0]["record"] != nil {
		t.Errorf("level = %v, record present = %t, want a warning without it", entries[0]["level"], entries[0]["record"] != nil)
	}
}

// Writes to anything but a regular file can block with no deadline to end them,
// or go nowhere, so nothing else is accepted as a logfile. Refusing one leaves
// the installed destination alone, and does not block.
func TestLogfileThatIsNotARegularFileIsRefused(t *testing.T) {
	fifo := func(t *testing.T) string {
		path := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		return path
	}
	paths := map[string]func(t *testing.T) string{
		"FIFO nobody reads": fifo,
		"FIFO with a reader": func(t *testing.T) string {
			path := fifo(t)
			reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatalf("OpenFile: %v", err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			return path
		},
		"socket": func(t *testing.T) string {
			_, path := stalledDaemon(t)
			return path
		},
		"directory": func(t *testing.T) string { return t.TempDir() },
		"device":    func(*testing.T) string { return "/dev/null" },
		"full device": func(t *testing.T) string {
			if _, err := os.Stat("/dev/full"); err != nil {
				t.Skip("no /dev/full")
			}
			return "/dev/full"
		},
	}
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			current := filepath.Join(t.TempDir(), "current.log")
			l := &Logger{}
			if err := l.Configure(logfileSettings(current)); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			t.Cleanup(func() { _ = l.Close() })
			if err := l.Configure(logfileSettings(path(t))); err == nil {
				t.Fatal("Configure accepted it")
			}
			logCommand(l, "/bin/still-recorded")
			expectCommands(t, current, []string{"/bin/still-recorded"})
		})
	}
}

// A lock another process keeps is waited for once by the events queued behind
// it, not once each, and all of them are still written.
func TestEventsBehindALockedLogfileWaitTogether(t *testing.T) {
	captureDaemonLog(t)
	path := filepath.Join(t.TempDir(), "sudo.log")
	const (
		writers = 16
		timeout = 250 * time.Millisecond
	)
	l := &Logger{writeTimeout: timeout}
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

	start := time.Now()
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() { l.Log(&Event{Type: Accept, Command: "/bin/queued"}) })
	}
	wg.Wait()
	if took := time.Since(start); took > writers*timeout/4 {
		t.Errorf("%d events took %v with a timeout of %v", writers, took, timeout)
	}
	if got := strings.Count(commandsIn(t, path), "/bin/queued"); got != writers {
		t.Errorf("%d records written, want %d", got, writers)
	}
}
