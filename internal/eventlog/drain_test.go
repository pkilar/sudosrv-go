// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// drainTimeout is the write timeout of the tests here, and with it their bound
// on draining a destination.
const drainTimeout = 200 * time.Millisecond

var drainedCommand = regexp.MustCompile(`/bin/drain-(\d+)\b`)

// tricklingDatagramDaemon is a syslog daemon that takes one datagram per
// interval for ever, with a queue that is already full. finish lets it take
// what is left at once and returns everything it took.
func tricklingDatagramDaemon(t *testing.T) (sink *syslogSink, finish func() []string) {
	t.Helper()
	path := socketPath(t)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	filler := syslogTo("unixgram", path)
	fillDatagramSocket(t, filler)
	if err := filler.close(); err != nil {
		t.Fatalf("closing the filling connection: %v", err)
	}

	const end = "end of test"
	hurry := make(chan struct{})
	received := make(chan []string, 1)
	go func() {
		var got []string
		buf := make([]byte, 1<<20)
		for {
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) == end {
				received <- got
				return
			}
			got = append(got, string(buf[:n]))
			select {
			case <-hurry:
			case <-time.After(drainTimeout / 2):
			}
		}
	}()
	return syslogTo("unixgram", path), func() []string {
		t.Helper()
		close(hurry)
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

// tricklingStreamDaemon is a syslog daemon on a stream socket that reads a
// little at a time for ever: always some within the timeout, never a large
// record within several.
func tricklingStreamDaemon(t *testing.T) (sink *syslogSink, finish func() []string) {
	t.Helper()
	path := socketPath(t)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var (
		mu    sync.Mutex
		conns []net.Conn
		got   []string
		wg    sync.WaitGroup
	)
	hurry := make(chan struct{})
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() {
				var all strings.Builder
				buf := make([]byte, 64<<10)
				for {
					n, err := conn.Read(buf)
					all.Write(buf[:n])
					if err != nil {
						break
					}
					select {
					case <-hurry:
					case <-time.After(drainTimeout / 4):
					}
				}
				mu.Lock()
				defer mu.Unlock()
				for line := range strings.Lines(all.String()) {
					if strings.HasSuffix(line, "\n") { // a whole record
						got = append(got, line)
					}
				}
			})
		}
	})
	finished := false
	finish = func() []string {
		if !finished {
			finished = true
			close(hurry)
			_ = listener.Close()
			// The sinks have closed their ends, or never will.
			mu.Lock()
			for _, c := range conns {
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
			}
			mu.Unlock()
			wg.Wait()
			for _, c := range conns {
				_ = c.Close()
			}
		}
		return got
	}
	t.Cleanup(func() { finish() })
	return syslogTo("unix", path), finish
}

// reportedCommands returns the numbers of the events the daemon's log holds the
// records of, once for each time it does.
func reportedCommands(t *testing.T, logs *syncBuffer) []string {
	t.Helper()
	var numbers []string
	for _, entry := range logs.entries(t) {
		record, ok := entry["record"].(string)
		if !ok {
			continue
		}
		if entry["level"] != "ERROR" {
			t.Errorf("record reported at %v, want ERROR", entry["level"])
		}
		if match := drainedCommand.FindStringSubmatch(record); match != nil {
			numbers = append(numbers, match[1])
		}
	}
	return numbers
}

// Shutdown and a reload return within their bound however long the destination
// could go on taking a little, and every event on its way there is delivered or
// reported with its record: none is lost, none both.
func TestReplacingOrClosingATricklingDestinationIsBounded(t *testing.T) {
	long := strings.Repeat("x ", 27000)
	destinations := map[string]struct {
		daemon func(*testing.T) (*syslogSink, func() []string)
		format string
		event  func(n int) *Event
	}{
		"datagram, small and split records": {tricklingDatagramDaemon, FormatSudo, func(n int) *Event {
			e := &Event{Type: Accept, SubmitUser: "alice", Command: fmt.Sprintf("/bin/drain-%d", n)}
			if n == 0 {
				e.RunArgv = []string{"drain", long}
			}
			return e
		}},
		"stream, whole records": {tricklingStreamDaemon, FormatJSON, func(n int) *Event {
			return &Event{Type: Accept, SubmitUser: "alice", Command: fmt.Sprintf("/bin/drain-%d", n),
				RunEnv: []string{strings.Repeat("v", 1<<20)}}
		}},
	}
	reconfigurations := map[string]func(*testing.T, *Logger) error{
		"shutdown": func(_ *testing.T, l *Logger) error { return l.Shutdown() },
		"reload": func(t *testing.T, l *Logger) error {
			return l.Configure(logfileSettings(filepath.Join(t.TempDir(), "after.log")))
		},
	}
	for destination, d := range destinations {
		for name, reconfigure := range reconfigurations {
			t.Run(destination+"/"+name, func(t *testing.T) {
				logs := captureDaemonLog(t)
				daemon, finish := d.daemon(t)
				sink := &countingSink{sink: daemon}
				l := &Logger{writeTimeout: drainTimeout}
				l.replace(&activeSink{sink: sink, format: d.format, priority: map[EventType]int{Accept: 6}})
				t.Cleanup(func() { _ = l.Close() })

				const writers = 8
				var wg sync.WaitGroup
				var logged []string
				for n := range writers {
					logged = append(logged, fmt.Sprint(n))
					wg.Go(func() { l.Log(d.event(n)) })
				}
				for sink.entered.Load() < writers {
					if t.Context().Err() != nil {
						t.Fatal("test ended")
					}
					runtime.Gosched()
				}

				start := time.Now()
				if err := reconfigure(t, l); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if took := time.Since(start); took > 10*drainTimeout {
					t.Errorf("%s took %v with a timeout of %v", name, took, drainTimeout)
				}
				wg.Wait()

				var delivered []string
				for _, message := range finish() {
					if match := drainedCommand.FindStringSubmatch(message); match != nil {
						// A split record is delivered once all of it is, and
						// the trickle is too slow for that: the messages that
						// did go are reported as well. They alone hold the
						// long argument. Their size, at most maxlen and a
						// header, does not set them apart.
						if strings.Contains(message, long[:64]) {
							continue
						}
						delivered = append(delivered, match[1])
					}
				}
				reported := reportedCommands(t, logs)
				if len(reported) == 0 {
					t.Error("no event was given up: the destination was not slow enough to test the bound")
				}
				seen := map[string]int{}
				for _, n := range append(delivered, reported...) {
					seen[n]++
				}
				for _, n := range logged {
					if seen[n] != 1 {
						t.Errorf("event %s delivered or reported %d times, want once (delivered %v, reported %v)",
							n, seen[n], delivered, reported)
					}
				}
			})
		}
	}
}

// awaitPending returns once n events are on their way to the installed sink.
func awaitPending(t *testing.T, l *Logger, n int) {
	t.Helper()
	l.mu.RLock()
	active := l.active
	l.mu.RUnlock()
	for {
		active.mu.Lock()
		writing := 0
		for d := range active.pending {
			if d.writing {
				writing++
			}
		}
		active.mu.Unlock()
		if writing >= n {
			return
		}
		if t.Context().Err() != nil {
			t.Fatal("test ended")
		}
		runtime.Gosched()
	}
}

// While a replaced destination is still held up by an event, new events go to
// the new one at once; during a shutdown they are reported at once.
func TestNewEventsDoNotWaitForADrain(t *testing.T) {
	after := filepath.Join(t.TempDir(), "after.log")
	for name, tc := range map[string]struct {
		reconfigure func(*Logger) error
		arrived     func(*testing.T, *syncBuffer)
	}{
		"reload": {
			func(l *Logger) error { return l.Configure(logfileSettings(after)) },
			func(t *testing.T, _ *syncBuffer) {
				if got := commandsIn(t, after); !strings.Contains(got, "/bin/drain-2") {
					t.Errorf("new destination holds %q, want the new event", got)
				}
			},
		},
		"shutdown": {
			(*Logger).Shutdown,
			func(t *testing.T, logs *syncBuffer) {
				if got := reportedCommands(t, logs); len(got) != 1 || got[0] != "2" {
					t.Errorf("reported %v, want the new event", got)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureDaemonLog(t)
			gate := &gateSink{entered: make(chan struct{}), release: make(chan struct{})}
			l := &Logger{}
			l.replace(sudoLines(gate))
			t.Cleanup(func() { _ = l.Close() })

			var wg sync.WaitGroup
			wg.Go(func() { l.Log(&Event{Type: Accept, Command: "/bin/drain-1"}) })
			<-gate.entered
			finished := make(chan struct{})
			wg.Go(func() {
				defer close(finished)
				if err := tc.reconfigure(l); err != nil {
					t.Errorf("reconfiguring: %v", err)
				}
			})
			awaitReplaced(t, l, gate)

			l.Log(&Event{Type: Accept, Command: "/bin/drain-2"})
			select {
			case <-finished:
				t.Error("the reconfiguration ended while an event was on its way to the old sink")
			default:
			}
			tc.arrived(t, logs)
			close(gate.release)
			wg.Wait()
		})
	}
}

// awaitReplaced returns once old is no longer the installed sink.
func awaitReplaced(t *testing.T, l *Logger, old sink) {
	t.Helper()
	for {
		l.mu.RLock()
		installed := l.active.sink
		l.mu.RUnlock()
		if installed != old {
			return
		}
		if t.Context().Err() != nil {
			t.Fatal("test ended")
		}
		runtime.Gosched()
	}
}

// A write that cannot be interrupted, as to a file on a hung mount, holds up
// neither Shutdown nor the events behind it: each is reported, once.
func TestWriteThatDoesNotReturnDoesNotHoldUpShutdown(t *testing.T) {
	logs := captureDaemonLog(t)
	// A pipe nobody reads stands for the mount: writing more than it holds
	// does not return.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	stuck := &fileSink{path: "pipe", timeFormat: defaultLogfileTimeFormat, f: w,
		abandonment: newAbandonment(), turn: make(chan struct{}, 1)}
	l := &Logger{writeTimeout: drainTimeout}
	l.replace(sudoLines(stuck))

	var wg sync.WaitGroup
	log := func(n int) {
		wg.Go(func() {
			l.Log(&Event{Type: Accept, Command: fmt.Sprintf("/bin/drain-%d %s", n, strings.Repeat("x", 1<<20))})
		})
	}
	log(0)
	if _, err := io.ReadFull(r, make([]byte, 1)); err != nil { // it is being written
		t.Fatalf("Read: %v", err)
	}
	log(1)
	log(2)
	awaitPending(t, l, 3)

	start := time.Now()
	err = l.Shutdown()
	if took := time.Since(start); took > drainTimeout+DrainGrace+2*time.Second {
		t.Errorf("Shutdown took %v", took)
	}
	if err == nil {
		t.Error("Shutdown returned no error for a write that never returned")
	}
	expectReported := func(when string) {
		t.Helper()
		seen := map[string]int{}
		for _, n := range reportedCommands(t, logs) {
			seen[n]++
		}
		if len(seen) != 3 || seen["0"] != 1 || seen["1"] != 1 || seen["2"] != 1 {
			t.Errorf("%s: reports by event %v, want each of three once", when, seen)
		}
	}
	expectReported("on return from Shutdown")

	// The write returns after all: the sink is closed, which ends the copy,
	// and nothing is reported again.
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	wg.Wait()
	expectReported("after the write returned")
}

// The daemon's log gets no more of one event than a stated size, whatever a
// client sends, and says how much there was.
func TestReportOfAnUndeliveredEventIsCut(t *testing.T) {
	// Two bytes a character, so that a cut can fall inside one.
	command := "/bin/" + strings.Repeat("é", 1<<20)
	user := strings.Repeat("u", 200<<10)
	line := (&Event{Command: command}).SudoLine()
	for name, prepare := range map[string]func(*testing.T, *Logger){
		"destination down": func(t *testing.T, l *Logger) {
			l.replace(sudoLines(syslogTo("unixgram", socketPath(t))))
		},
		"after shutdown": func(t *testing.T, l *Logger) {
			l.replace(sudoLines(syslogTo("unixgram", socketPath(t))))
			if err := l.Shutdown(); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureDaemonLog(t)
			l := &Logger{}
			prepare(t, l)
			t.Cleanup(func() { _ = l.Close() })
			l.Log(&Event{Type: Accept, SubmitUser: user, Command: command})

			entries := logs.entries(t)
			if len(entries) != 1 {
				t.Fatalf("daemon logged %d entries, want one", len(entries))
			}
			for key, whole := range map[string]string{"record": line, "submituser": user} {
				got, _ := entries[0][key].(string)
				marker := fmt.Sprintf(" [cut: %d bytes in all]", len(whole))
				kept, ok := strings.CutSuffix(got, marker)
				if !ok {
					t.Errorf("%s of %d bytes does not end in %q", key, len(got), marker)
					continue
				}
				if len(kept) > 64<<10 || len(kept) < 64<<10-utf8.UTFMax || !strings.HasPrefix(whole, kept) || !utf8.ValidString(kept) {
					t.Errorf("%s keeps %d bytes, want the first 64 KiB of it, between characters", key, len(kept))
				}
			}
		})
	}
}

// A record of the stated size or less is reported whole.
func TestReportedRecordOfTheLimitIsWhole(t *testing.T) {
	whole := strings.Repeat("a", maxReportedRecord)
	if got := reported(whole); got != whole {
		t.Errorf("%d bytes came back as %d", len(whole), len(got))
	}
	if got := reported(whole + "b"); got == whole+"b" {
		t.Error("a record over the limit came back whole")
	}
}

// A thousand reloads under concurrent writers lose no event and leave nothing
// behind.
func TestManyReloadsUnderWritersLeakNothing(t *testing.T) {
	logs := captureDaemonLog(t)
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	descriptors := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		return len(entries)
	}
	files, goroutines := descriptors(), runtime.NumGoroutine()

	var failed atomic.Bool
	numbers := logWhile(l, func() {
		for range 1000 {
			if err := l.Configure(logfileSettings(path)); err != nil {
				failed.Store(true)
				t.Errorf("Configure: %v", err)
				return
			}
		}
	})
	if failed.Load() {
		return
	}
	if got := descriptors(); got > files {
		t.Errorf("%d descriptors open after the reloads, %d before", got, files)
	}
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > goroutines; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Errorf("%d goroutines after the reloads, %d before", runtime.NumGoroutine(), goroutines)
			break
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var records []string
	for line := range strings.Lines(commandsIn(t, path)) {
		records = append(records, line)
	}
	expectExactlyOnce(t, records, numbers)
	if entries := logs.entries(t); len(entries) != 0 {
		t.Errorf("daemon logged %d entries, want none", len(entries))
	}
}
