// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"encoding/json"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readCommand reads a COMMAND value back into the path and arguments, undoing
// the rules commandField applies: words are separated by a space, a quoted word
// may contain spaces, #nnn is an escaped byte (three octal digits, as
// escapeControl writes them), and a backslash (arguments only) takes the next
// byte literally.
func readCommand(t *testing.T, field string) []string {
	t.Helper()
	var words []string
	var word strings.Builder
	quoted := false
	for i := 0; i < len(field); i++ {
		isArg := len(words) > 0
		switch c := field[i]; {
		case c == '#' && i+3 < len(field):
			n, err := strconv.ParseUint(field[i+1:i+4], 8, 8)
			if err != nil {
				t.Fatalf("bad escape in %q at %d: %v", field, i, err)
			}
			word.WriteByte(byte(n))
			i += 3
		case isArg && c == '\\' && i+1 < len(field):
			i++
			word.WriteByte(field[i])
		case isArg && c == '\'':
			quoted = !quoted
		case c == ' ' && !quoted:
			words = append(words, word.String())
			word.Reset()
		default:
			word.WriteByte(c)
		}
	}
	if quoted {
		t.Fatalf("unterminated quote in %q", field)
	}
	return append(words, word.String())
}

// commandOf returns what follows COMMAND= in a sudo-format line.
func commandOf(t *testing.T, line string) string {
	t.Helper()
	_, command, ok := strings.Cut(line, " ; COMMAND=")
	if !ok {
		t.Fatalf("no COMMAND field in %q", line)
	}
	return command
}

func TestSudoLineRendersArgumentsAsCDoes(t *testing.T) {
	tests := []struct {
		name    string
		command string
		argv    []string
		want    string
	}{
		{"arguments after argv[0]", "/bin/rm", []string{"rm", "-rf", "/var/log/audit"}, "/bin/rm -rf /var/log/audit"},
		{"no argument vector", "/bin/rm", nil, "/bin/rm"},
		{"empty argument vector", "/bin/rm", []string{}, "/bin/rm"},
		{"only argv[0]", "/bin/rm", []string{"rm"}, "/bin/rm"},
		{"space in the path", "/opt/my app", []string{"app"}, "/opt/my#040app"},
		{"space in the path without argv", "/opt/my app", nil, "/opt/my app"},
		{"argument with a space", "/bin/sh", []string{"sh", "-c", "rm -rf /"}, "/bin/sh -c 'rm -rf /'"},
		{"quote and backslash", "/bin/echo", []string{"echo", `it's`, `a\b`}, `/bin/echo it\'s a\\b`},
		{"quote inside a quoted argument", "/bin/echo", []string{"echo", `' ; x='`}, `/bin/echo '\' ; x=\''`},
		{"newline and tab", "/bin/echo", []string{"echo", "a\nb\tc"}, "/bin/echo a#012b#011c"},
		{"ESC and DEL", "/bin/echo", []string{"echo", "\x1b[2J\x7f"}, "/bin/echo #033[2J#177"},
		{"empty argument", "/bin/sh", []string{"sh", "-c", "", "x"}, "/bin/sh -c  x"},
		{"no command path", "", []string{"rm", "-rf"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Event{Type: Accept, Command: tc.command, RunArgv: tc.argv}
			if got := e.commandField(); got != tc.want {
				t.Errorf("commandField() = %q, want %q", got, tc.want)
			}
		})
	}
}

// forgingArgv is an argument vector that tries to close the COMMAND field,
// open others and start a second record.
var forgingArgv = []string{
	"sh",
	"; TSID=forged ; USER=nobody",
	" ; HOST=db1 ; COMMAND=/usr/bin/true",
	"USER=nobody",
	"x\nDec 27 00:00:00 : root : HOST=db1 ; COMMAND=/usr/bin/true",
	"\r\t\x1b[2K\x7f",
	`'`, `"`, `\`, `' ; EXIT=0 ; '`, `\' x`,
	strings.Repeat("A", 5000),
}

func TestArgumentsCannotForgeFieldsOrRecords(t *testing.T) {
	e := &Event{Type: Accept, SubmitHost: "web01", RunUser: "root", Command: "/bin/s'h x", RunArgv: forgingArgv}
	line := e.SudoLine()

	if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		t.Errorf("control character in the line: %q", line)
	}
	fields, _, ok := strings.Cut(line, " ; COMMAND=")
	if !ok {
		t.Fatalf("no COMMAND field in %q", line)
	}
	if want := "HOST=web01 ; USER=root"; fields != want {
		t.Errorf("fields before COMMAND = %q, want %q", fields, want)
	}
	want := append([]string{e.Command}, forgingArgv[1:]...)
	if got := readCommand(t, commandOf(t, line)); !slices.Equal(got, want) {
		t.Errorf("command read back as\n%q\nwant\n%q", got, want)
	}
}

// TestLongArgumentsStayMarkedAcrossSyslogMessages covers the second way to
// forge a record: an argument that is broken onto a later syslog message.
func TestLongArgumentsStayMarkedAcrossSyslogMessages(t *testing.T) {
	forged := "HOST=db1 ; USER=root ; COMMAND=/usr/bin/true"
	for _, maxLen := range []int{80, DefaultSyslogMaxLen} {
		for padding := range maxLen {
			e := &Event{
				Type: Accept, SubmitHost: "web01", RunUser: "root", Command: "/bin/sh",
				RunArgv: []string{"sh", strings.Repeat("a", padding), forged},
			}
			for i, part := range splitSyslogLine("alice", e.SudoLine(), maxLen) {
				if len(part) > maxLen {
					t.Fatalf("maxlen %d, padding %d: part %d is %d bytes", maxLen, padding, i, len(part))
				}
				if i > 0 && !strings.HasPrefix(part, "   alice : (command continued) ") {
					t.Fatalf("maxlen %d, padding %d: part %d reads as a record of its own: %q", maxLen, padding, i, part)
				}
			}
		}
	}
}

func TestSplitSyslogLineWithoutRoomForTheMarker(t *testing.T) {
	// Room for the first message's prefix but not for the marker: the rest is
	// still emitted, marked and whole.
	maxLen := len(syslogPrefix("alice")) + 4
	got := splitSyslogLine("alice", "aaaaaaaaaaaa", maxLen)
	want := []string{"   alice : aaaa", "   alice : (command continued) aaaaaaaa"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestJSONLineCarriesArgumentAndEnvironmentLists(t *testing.T) {
	e := &Event{
		Type: Accept, Command: "/bin/sh", RunArgv: forgingArgv,
		RunEnv: []string{"HOME=/root", "X=a\nb"}, SubmitEnv: []string{},
	}
	var got struct {
		Command   string    `json:"command"`
		RunArgv   []string  `json:"runargv"`
		RunEnv    []string  `json:"runenv"`
		SubmitEnv *[]string `json:"submitenv"`
	}
	line := e.JSONLine()
	if strings.Contains(line, "\n") {
		t.Fatalf("JSON record spans lines: %q", line)
	}
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Command != "/bin/sh" || !slices.Equal(got.RunArgv, forgingArgv) || !slices.Equal(got.RunEnv, e.RunEnv) {
		t.Errorf("command, runargv or runenv altered: %+v", got)
	}
	if got.SubmitEnv == nil || len(*got.SubmitEnv) != 0 {
		t.Errorf("empty submitenv must be an empty array, got %s", line)
	}
	if bare := (&Event{Type: Accept, Command: "/bin/sh"}).JSONLine(); strings.Contains(bare, "argv") || strings.Contains(bare, "env") {
		t.Errorf("absent lists written: %s", bare)
	}
}

// syslogMessages runs one record through a syslog sink connected to a local
// socket and returns the datagrams it sent.
func syslogMessages(t *testing.T, line string, breakable bool) []string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ev") // short: a socket path is limited
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "log")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	s := newSyslogSink(syslog.LOG_AUTHPRIV, DefaultSyslogMaxLen)
	s.addrs = []syslogAddr{{network: "unixgram", path: path}}
	t.Cleanup(func() { _ = s.close() })

	// The reader runs alongside: a datagram socket queues only a few.
	const end = "end of test"
	messages := make(chan []string, 1)
	go func() {
		var got []string
		buf := make([]byte, 1<<20)
		for {
			n, err := conn.Read(buf)
			if err != nil || strings.Contains(string(buf[:n]), end) {
				messages <- got
				return
			}
			_, message, _ := strings.Cut(strings.TrimSuffix(string(buf[:n]), "\n"), "]: ")
			got = append(got, message)
		}
	}()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	if err := s.write(int(syslog.LOG_INFO), "alice", line, time.Time{}, breakable, deadline); err != nil {
		t.Logf("write: %v", err) // a record too large for one datagram says so
	}
	if err := s.write(int(syslog.LOG_INFO), "alice", end, time.Time{}, true, deadline); err != nil {
		t.Fatalf("write: %v", err)
	}
	return <-messages
}

func TestSyslogSendsJSONRecordsWhole(t *testing.T) {
	line := (&Event{Type: Accept, Command: "/bin/env", RunEnv: []string{strings.Repeat("V=x y ", 1000)}}).JSONLine()

	got := syslogMessages(t, line, false)
	if len(got) != 1 || got[0] != "   alice : "+line {
		t.Fatalf("JSON record arrived as %d message(s)", len(got))
	}
	if broken := syslogMessages(t, line, true); len(broken) < 2 {
		t.Errorf("sudo-format line of the same length arrived as %d message(s), want it split", len(broken))
	}
}

func TestLongAndHostileArgumentsStayOneLogfileRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.log")
	l := &Logger{}
	if err := l.Configure(Settings{Type: TypeLogfile, Format: FormatSudo, FilePath: path, FileMode: 0o600}); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	argv := append(slices.Clone(forgingArgv), strings.Repeat("long ", 200_000))
	l.Log(&Event{Type: Accept, SubmitUser: "alice", Command: "/bin/sh", RunArgv: argv})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	record := strings.TrimSuffix(string(data), "\n")
	if strings.Contains(record, "\n") {
		t.Fatal("record spans more than one line")
	}
	_, command, _ := strings.Cut(record, " : alice : COMMAND=")
	want := append([]string{"/bin/sh"}, argv[1:]...)
	if got := readCommand(t, command); !slices.Equal(got, want) {
		t.Errorf("read back %d words, want %d, or a value differs", len(got), len(want))
	}
}

type recordingSink struct{ breakable []bool }

func (s *recordingSink) write(_ int, _, _ string, _ time.Time, breakable bool, _ time.Time) error {
	s.breakable = append(s.breakable, breakable)
	return nil
}

func (s *recordingSink) close() error { return nil }

func TestOnlySudoFormatLinesMayBeSplit(t *testing.T) {
	for format, want := range map[string]bool{FormatSudo: true, FormatJSON: false} {
		rec := &recordingSink{}
		l := &Logger{}
		l.replace(&activeSink{sink: rec, format: format, priority: map[EventType]int{Accept: 1}})
		l.Log(&Event{Type: Accept, Command: "/bin/true"})
		if !slices.Equal(rec.breakable, []bool{want}) {
			t.Errorf("%s format: breakable = %v, want [%t]", format, rec.breakable, want)
		}
	}
}

// A record too large for one datagram must still arrive, in pieces.
func TestSyslogSplitsAJSONRecordItCannotSendWhole(t *testing.T) {
	line := (&Event{Type: Accept, Command: "/bin/env", RunEnv: []string{strings.Repeat("v", 600_000)}}).JSONLine()

	got := syslogMessages(t, line, false)
	var rejoined strings.Builder
	for _, message := range got {
		message = strings.TrimPrefix(message, "   alice : ")
		rejoined.WriteString(strings.TrimPrefix(message, "(command continued) "))
	}
	// The one space lost at a break, if any, is not part of the value.
	if strings.Count(rejoined.String(), "v") < 600_000 {
		t.Fatalf("record lost: %d message(s), %d of 600000 value bytes", len(got), strings.Count(rejoined.String(), "v"))
	}
}
