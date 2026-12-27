// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sudosrv/internal/config"
	"syscall"
	"testing"
)

// hostileValue carries every C0 control byte and DEL, each followed by text
// that would read as a forged record if it ever started a line of its own.
func hostileValue() (raw, escaped string) {
	var r, e strings.Builder
	for c := range 0x80 {
		if c >= 0x20 && c != 0x7f {
			continue
		}
		r.WriteByte(byte(c))
		fmt.Fprintf(&e, "#%03o", c)
	}
	const forged = "Aug  4 12:00:00 host sudo: root : COMMAND=/bin/sh"
	return r.String() + forged, e.String() + forged
}

// hostileEventFields returns one event per string field of Event, with only that
// field hostile. It walks the struct so that a field added later is covered
// without anyone remembering to extend a list.
func hostileEventFields(t *testing.T, value string) map[string]*Event {
	t.Helper()
	events := map[string]*Event{}
	typ := reflect.TypeFor[Event]()
	for f := range typ.Fields() {
		// Type is chosen by the server and selects the syslog priority.
		if f.Name == "Type" || f.Type.Kind() != reflect.String {
			continue
		}
		e := &Event{Type: Accept, SubmitUser: "alice", Command: "/bin/id"}
		reflect.ValueOf(e).Elem().FieldByIndex(f.Index).SetString(value)
		events[f.Name] = e
	}
	if len(events) < 12 {
		t.Fatalf("only %d string fields found on Event; the walk is broken", len(events))
	}
	return events
}

// logToFile runs one event through a real logfile sink and returns the bytes.
func logToFile(t *testing.T, format string, e *Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{}
	if err := l.Configure(Settings{Type: TypeLogfile, Format: format, FilePath: path, FileMode: 0600}); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	l.Log(e)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(data)
}

// assertOneCleanLine fails unless record is a single newline-terminated line
// with no byte from banned in it.
func assertOneCleanLine(t *testing.T, record string, banned func(byte) bool) {
	t.Helper()
	body, terminated := strings.CutSuffix(record, "\n")
	if !terminated {
		t.Fatalf("record is not newline-terminated: %q", record)
	}
	for i := range len(body) {
		if banned(body[i]) {
			t.Fatalf("raw control byte %#02x at offset %d of the record: %q", body[i], i, record)
		}
	}
}

// Pins escaping of every client-controlled field in the sudo format. Without it
// a user forges whole audit records with a newline, or hides and rewrites them
// on an operator's terminal with escape sequences.
func TestSudoFormatEscapesEveryField(t *testing.T) {
	t.Parallel()
	raw, escaped := hostileValue()
	for field, e := range hostileEventFields(t, raw) {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			record := logToFile(t, FormatSudo, e)
			assertOneCleanLine(t, record, func(c byte) bool { return c < 0x20 || c == 0x7f })
			if !strings.Contains(record, escaped) {
				t.Errorf("field %s is not in the record in escaped form: %q", field, record)
			}
		})
	}
}

// Pins one line per event in the JSON format, with the value carried intact.
// Without it a log shipper reading line by line ingests forged events.
func TestJSONFormatIsOneLinePerEventForHostileFields(t *testing.T) {
	t.Parallel()
	raw, _ := hostileValue()
	for field, e := range hostileEventFields(t, raw) {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			record := logToFile(t, FormatJSON, e)
			// encoding/json leaves DEL alone, which is legal JSON.
			assertOneCleanLine(t, record, func(c byte) bool { return c < 0x20 })

			_, object, found := strings.Cut(record, "{")
			if !found {
				t.Fatalf("no JSON object in %q", record)
			}
			var got map[string]string
			if err := json.Unmarshal([]byte("{"+object), &got); err != nil {
				t.Fatalf("record is not valid JSON: %v\n%q", err, record)
			}
			intact := false
			for _, v := range got {
				intact = intact || v == raw
			}
			if !intact {
				t.Errorf("field %s did not survive the JSON encoding: %v", field, got)
			}
		})
	}
}

// Pins O_NOFOLLOW on the event logfile. Without it a symlink planted at the log
// path makes the daemon append attacker-shaped lines to any file it can write.
func TestFileSinkRefusesSymlink(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name         string
		targetExists bool
	}{
		{"ExistingTarget", true},
		{"DanglingLink", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			target, link := filepath.Join(dir, "victim"), filepath.Join(dir, "sudo.log")
			if tt.targetExists {
				if err := os.WriteFile(target, []byte("untouched\n"), 0600); err != nil {
					t.Fatalf("write target: %v", err)
				}
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			l := &Logger{}
			err := l.Configure(Settings{Type: TypeLogfile, FilePath: link, FileMode: 0600})
			t.Cleanup(func() { _ = l.Close() })
			if !errors.Is(err, syscall.ELOOP) {
				t.Errorf("Configure on a symlink: err = %v, want ELOOP", err)
			}
			l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: "/bin/id"})

			data, err := os.ReadFile(target)
			switch {
			case tt.targetExists && (err != nil || string(data) != "untouched\n"):
				t.Errorf("symlink target changed: %q, %v", data, err)
			case !tt.targetExists && !errors.Is(err, os.ErrNotExist):
				t.Errorf("symlink target was created: %q, %v", data, err)
			}
		})
	}
}

// Pins that the logfile is created with the configured I/O log file mode. The
// audit trail names every command and its arguments, so a looser default would
// publish it to local users.
func TestFileSinkCreatesLogWithConfiguredMode(t *testing.T) {
	// The umask is process-wide, so this test is not parallel. Zeroing it
	// keeps a strict umask from hiding a mode that is too wide.
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })

	for _, tt := range []struct {
		name, keys string
		want       os.FileMode
	}{
		{"Default", "", 0600},
		{"IologMode", "local_storage:\n  iolog_mode: 0640\n", 0640},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath, configPath := filepath.Join(dir, "sudo.log"), filepath.Join(dir, "config.yaml")
			body := fmt.Sprintf("eventlog:\n  log_type: logfile\nlogfile:\n  path: %q\n%s", logPath, tt.keys)
			if err := os.WriteFile(configPath, []byte(body), 0600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := config.LoadConfig(configPath)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			l := &Logger{}
			if err := l.Configure(SettingsFrom(cfg)); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			t.Cleanup(func() { _ = l.Close() })

			info, err := os.Stat(logPath)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if got := info.Mode().Perm(); got != tt.want {
				t.Errorf("event log mode = %04o, want %04o", got, tt.want)
			}
		})
	}
}
