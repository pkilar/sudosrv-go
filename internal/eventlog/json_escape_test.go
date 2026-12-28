// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// awkwardText holds every character the json outputs must not leave raw, their
// neighbours, which they may, and a backslash ahead of what looks like the rest
// of an escape.
func awkwardText() string {
	var b strings.Builder
	for r := rune(0x7e); r <= 0xa0; r++ {
		b.WriteRune(r)
	}
	for r := rune(0x2027); r <= 0x202a; r++ {
		b.WriteRune(r)
	}
	b.WriteString("é 😀 ")
	b.WriteByte(0x5c)
	b.WriteString("u0085")
	return b.String()
}

// expectNothingRaw fails if line holds anything but printable characters and
// the valid UTF-8 outside the controls and line separators.
func expectNothingRaw(t *testing.T, line string) {
	t.Helper()
	if !utf8.ValidString(line) {
		t.Errorf("line is not UTF-8: %q", line)
	}
	for _, r := range line {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 {
			t.Errorf("line holds %U raw: %q", r, line)
			return
		}
	}
}

// Every string of a json event, names of lists included, is written without a
// raw control or line separator and parses back to what it was.
func TestJSONLineLeavesNoControlRaw(t *testing.T) {
	text := awkwardText()
	e := &Event{Type: Accept, TSID: text, ExitValue: text, Signal: text, Reason: text,
		SubmitUser: text, SubmitHost: text, RunUser: text, RunGroup: text, Command: text,
		RunChroot: text, RunCwd: text, TTYName: text,
		RunArgv: []string{text, "plain"}, RunEnv: []string{text}, SubmitEnv: []string{text},
		NumberLists: map[string][]int64{"ids" + text: {1, 2}}}

	line := e.JSONLine()
	expectNothingRaw(t, line)

	var got map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("Unmarshal %q: %v", line, err)
	}
	for _, key := range []string{"tsid", "exit_value", "signal", "reason", "submituser", "submithost",
		"runuser", "rungroup", "command", "runchroot", "runcwd", "ttyname"} {
		if got[key] != text {
			t.Errorf("%s = %q, want %q", key, got[key], text)
		}
	}
	for key, want := range map[string][]any{
		"runargv": {text, "plain"}, "runenv": {text}, "submitenv": {text}, "ids" + text: {1.0, 2.0},
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%q = %q, want %q", key, got[key], want)
		}
	}
}

// The whole line a destination gets, the submitting user's name ahead of the
// object included, is one line to any reader.
func TestJSONEventLogLineIsOneLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sudo.log")
	l := &Logger{}
	settings := logfileSettings(path)
	settings.Format = FormatJSON
	if err := l.Configure(settings); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	text := awkwardText()
	l.Log(&Event{Type: Accept, SubmitUser: text, Command: text})

	line, ok := strings.CutSuffix(commandsIn(t, path), "\n")
	if !ok {
		t.Fatalf("no line in %q", line)
	}
	expectNothingRaw(t, line)
}

// A text with nothing to escape comes back as it is, and the one given is not
// written to.
func TestEscapeJSONControlsLeavesOtherTextAlone(t *testing.T) {
	plain := []byte("{\"a\":\"é 😀 ~\"}\n")
	if got := EscapeJSONControls(plain); !bytes.Equal(got, plain) {
		t.Errorf("got %q", got)
	}
	given := []byte("\"\x7f\"")
	before := bytes.Clone(given)
	if got := EscapeJSONControls(given); string(got) == string(before) || !bytes.Equal(given, before) {
		t.Errorf("got %q, and the input is now %q", got, given)
	}
}
