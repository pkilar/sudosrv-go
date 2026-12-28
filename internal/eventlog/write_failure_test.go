// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/write_failure_test.go
package eventlog

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Every undelivered event is counted, and every one keeps its record in the
// daemon's log however many fail: that line is the only copy there is.
func TestUndeliveredEventsAreCountedAndAllKeptInTheDaemonLog(t *testing.T) {
	logs := captureDaemonLog(t)
	l := &Logger{}
	l.replace(&activeSink{sink: syslogTo("unixgram", socketPath(t)), format: FormatSudo,
		priority: map[EventType]int{Accept: 1}})

	const events = 50
	for range events {
		logCommand(l, "/bin/lost")
	}
	if got := l.WriteFailures(); got != events {
		t.Errorf("WriteFailures() = %d, want %d", got, events)
	}
	records := 0
	for _, entry := range logs.entries(t) {
		record, _ := entry["record"].(string)
		if entry["level"] == "ERROR" && strings.Contains(record, "COMMAND=/bin/lost") {
			records++
		}
	}
	if records != events {
		t.Errorf("daemon log holds %d records, want all %d", records, events)
	}
}

// An event that arrived imperfectly is not a failure, and the warning about it
// does not repeat for every event.
func TestDeliveredButImperfectEventsWarnAtALimitedRate(t *testing.T) {
	logs := captureDaemonLog(t)
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{writeTimeout: time.Millisecond}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	other, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("Flock: %v", err)
	}

	for range 50 {
		logCommand(l, "/bin/unlocked")
	}
	if got := l.WriteFailures(); got != 0 {
		t.Errorf("WriteFailures() = %d for events that were written", got)
	}
	entries := logs.entries(t)
	if len(entries) == 0 || len(entries) > logBurst {
		t.Errorf("daemon log holds %d warnings, want between 1 and %d", len(entries), logBurst)
	}
	if got := strings.Count(commandsIn(t, path), "/bin/unlocked"); got < 50 {
		t.Errorf("the logfile holds %d of 50 events", got)
	}
}

// refusingConn takes no datagram at all.
type refusingConn struct {
	net.Conn
	writes int
}

func (c *refusingConn) Write([]byte) (int, error) {
	c.writes++
	return 0, syscall.EMSGSIZE
}
func (c *refusingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *refusingConn) Close() error                     { return nil }

// Splitting smaller ends: a socket that takes nothing however small is a
// failure like any other, reported with the record.
func TestSplittingSmallerGivesUp(t *testing.T) {
	for _, breakable := range []bool{true, false} {
		conn := &refusingConn{}
		s := newSyslogSink(0, 1<<20)
		s.conn = conn
		err := s.write(1, "alice", strings.Repeat("x ", 100_000), time.Now(), breakable, time.Second)
		if err == nil || !strings.Contains(err.Error(), "not delivered") {
			t.Errorf("breakable=%t: write() = %v, want it reported as not delivered", breakable, err)
		}
		if _, delivered := errors.AsType[*deliveredError](err); delivered {
			t.Errorf("breakable=%t: reported as delivered", breakable)
		}
		if conn.writes > 40 {
			t.Errorf("breakable=%t: %d attempts", breakable, conn.writes)
		}
	}
}

// A file left ending part way through a line, by a crash or another writer,
// gets the next record on a line of its own, and a whole one gets no blank.
func TestRecordStartsOnAFreshLine(t *testing.T) {
	for name, tc := range map[string]struct {
		before string
		lines  int
	}{
		"no file":       {lines: 1},
		"empty":         {before: "", lines: 1},
		"whole line":    {before: "old record\n", lines: 2},
		"half a record": {before: "old rec", lines: 2},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.log")
			if name != "no file" {
				if err := os.WriteFile(path, []byte(tc.before), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
			}
			l := &Logger{}
			if err := l.Configure(logfileSettings(path)); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			t.Cleanup(func() { _ = l.Close() })
			logCommand(l, "/bin/new")

			data := commandsIn(t, path)
			lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
			if len(lines) != tc.lines || !strings.Contains(lines[len(lines)-1], "/bin/new") ||
				strings.Contains(data, "\n\n") || !strings.HasPrefix(data, tc.before) {
				t.Errorf("file = %q, want %d lines, the last the new record", data, tc.lines)
			}
		})
	}
}

// Read access is wanted only to see how the file ends: without it the logfile
// is still written.
func TestWriteOnlyLogfileIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.log")
	if err := os.WriteFile(path, []byte("old"), 0o200); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	l := &Logger{}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	logCommand(l, "/bin/one")
	logCommand(l, "/bin/two")
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	data := commandsIn(t, path)
	for _, want := range []string{"/bin/one\n", "/bin/two\n"} {
		if !strings.Contains(data, want) {
			t.Errorf("file = %q, want %q", data, want)
		}
	}
}
