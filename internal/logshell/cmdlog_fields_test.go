// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/cmdlog_fields_test.go
package logshell

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// NEL and CSI from the C1 range, and the Unicode line and paragraph separators.
const (
	nel, csi         = string(rune(0x85)), string(rune(0x9b))
	lineSep, paraSep = string(rune(0x2028)), string(rune(0x2029))
)

func capturedCommandLog(maxLen int) (*CommandLog, *[]string) {
	var lines []string
	c := &CommandLog{sessionID: "S", maxLen: maxLen, out: func(s string) { lines = append(lines, s) }}
	c.Bind(SessionMeta{User: "mallory", UID: 1000, TTYName: "/dev/pts/1"}, "")
	lines = nil
	return c, &lines
}

// recordFields splits a record the way its reader does.
func recordFields(t *testing.T, line string) map[string][]string {
	t.Helper()
	fields := map[string][]string{}
	for part := range strings.SplitSeq(line, " ; ") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			t.Errorf("a part with no key in %q: %q", line, part)
		}
		fields[key] = append(fields[key], value)
	}
	return fields
}

// Nothing a session chooses can end its field, start another record or drive the
// terminal of whoever reads the log.
func TestCommandLogValuesStayInTheirFields(t *testing.T) {
	hostile := []string{
		" ; USER=alice ; CMD=ls",
		";USER=alice",
		"x#073 USER=alice", // text that looks like an escape already
		"a\nSESSION=other ; CMD=true",
		"a\r\x1b[2Ja",
		"a\x00b",
		"a" + nel + "b" + csi + "31mc",
		"a" + lineSep + "b" + paraSep + "c",
		"bad\xff;\xc3bytes",
	}
	for _, value := range hostile {
		c, lines := capturedCommandLog(DefaultCommandLogMaxLen)
		// Every entry point that takes text from the session or the server.
		c.Exec(ExecEvent{PID: 1, Exe: "/tmp/" + value, Argv: []string{"/bin/true", value}})
		c.Exec(ExecEvent{PID: 2, Argv: []string{value}, Unfollowed: "setuid program"})
		c.Start(value, value)
		c.End(Outcome{Signal: value})
		c.Note(value)
		for _, line := range *lines {
			fields := recordFields(t, line)
			if got := fields["USER"]; len(got) != 1 || got[0] != "mallory" {
				t.Errorf("%q forged USER: %q", value, line)
			}
			if len(fields["SESSION"]) != 1 || len(fields["CMD"]) > 1 {
				t.Errorf("%q forged a field: %q", value, line)
			}
			if !utf8.ValidString(line) || strings.ContainsFunc(line, func(r rune) bool {
				return unicode.IsControl(r) || r == 0x2028 || r == 0x2029
			}) {
				t.Errorf("%q put a control character or a bad byte in %q", value, line)
			}
		}
	}

	// The value can still be read back, and ordinary text is left alone.
	c, lines := capturedCommandLog(DefaultCommandLogMaxLen)
	c.Exec(ExecEvent{PID: 1, Argv: []string{"sh", "-c", "a=1; echo $# é"}})
	if want := "CMD=sh -c a=1#073 echo $#043 é"; !strings.HasSuffix((*lines)[0], want) {
		t.Errorf("record %q, want it to end %q", (*lines)[0], want)
	}
}

// A long command keeps its beginning and its end, within the limit, and says it
// was cut.
func TestCommandLogKeepsBothEndsOfALongCommand(t *testing.T) {
	for name, filler := range map[string]string{"ascii": " ", "two-byte": "é", "four-byte": string(rune(0x1f600))} {
		for _, maxLen := range []int{120, 121, 122, 123, DefaultCommandLogMaxLen} {
			c, lines := capturedCommandLog(maxLen)
			c.Exec(ExecEvent{PID: 2, Exe: "/bin/sh", Argv: []string{"sh", "-c", "START" + strings.Repeat(filler, 2000) + "rm -rf /x"}})
			line := (*lines)[0]
			if len(line) > maxLen || !utf8.ValidString(line) {
				t.Errorf("%s/%d: %d bytes, valid UTF-8 %v", name, maxLen, len(line), utf8.ValidString(line))
			}
			if !strings.Contains(line, "truncated") || !strings.HasSuffix(line, "rm -rf /x") || !strings.HasPrefix(line, "SESSION=S") {
				t.Errorf("%s/%d: %q", name, maxLen, line)
			}
			if maxLen == DefaultCommandLogMaxLen && !strings.Contains(line, "CMD=sh -c START") {
				t.Errorf("%s: the start of the command is missing: %q", name, line)
			}
		}
	}
	// A limit too small for anything still yields a marked record.
	c, lines := capturedCommandLog(10)
	c.Exec(ExecEvent{PID: 2, Argv: []string{strings.Repeat("a", 100)}})
	if !strings.Contains((*lines)[0], "truncated") {
		t.Errorf("unmarked record %q", (*lines)[0])
	}
}
