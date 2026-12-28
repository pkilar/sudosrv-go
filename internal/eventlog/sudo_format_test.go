// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/sudo_format_test.go
package eventlog

import (
	"fmt"
	"strings"
	"testing"
)

// fieldSetters puts a value into each string a client supplies that the sudo
// format shows ahead of COMMAND.
var fieldSetters = map[string]func(e *Event, v string){
	"reason":     func(e *Event, v string) { e.Reason = v },
	"submithost": func(e *Event, v string) { e.SubmitHost = v },
	"ttyname":    func(e *Event, v string) { e.TTYName = v },
	"runchroot":  func(e *Event, v string) { e.RunChroot = v },
	"runcwd":     func(e *Event, v string) { e.RunCwd = v },
	"runuser":    func(e *Event, v string) { e.RunUser = v },
	"rungroup":   func(e *Event, v string) { e.RunGroup = v },
	"tsid":       func(e *Event, v string) { e.TSID = v },
	"exit_value": func(e *Event, v string) { e.ExitValue = v },
	"signal":     func(e *Event, v string) { e.Signal = v },
}

// C1 controls drive a terminal as ESC sequences do (0x9b is CSI), and DEL
// erases; both are shown as the bytes they are made of.
func TestSudoLineEscapesC1AndDEL(t *testing.T) {
	for r := rune(0x7f); r <= 0x9f; r++ {
		var want strings.Builder
		for _, b := range []byte(string(r)) {
			fmt.Fprintf(&want, "#%03o", b)
		}
		value := "a" + string(r) + "b"
		escaped := "a" + want.String() + "b"
		for name, set := range fieldSetters {
			e := &Event{Type: Accept, Command: "/bin/true"}
			set(e, value)
			if line := e.SudoLine(); !strings.Contains(line, escaped) || strings.ContainsRune(line, r) {
				t.Errorf("%s with %U: %q, want it written %q", name, r, line, escaped)
			}
		}
		for name, e := range map[string]*Event{
			"command":       {Type: Accept, Command: value},
			"argument":      {Type: Accept, Command: "/bin/echo", RunArgv: []string{"echo", value}},
			"argv0 command": {Type: Accept, Command: value, RunArgv: []string{"x"}},
		} {
			if line := e.SudoLine(); !strings.Contains(line, escaped) || strings.ContainsRune(line, r) {
				t.Errorf("%s with %U: %q, want it written %q", name, r, line, escaped)
			}
		}
		if got := EscapeControl(value); got != escaped {
			t.Errorf("EscapeControl(%U) = %q, want %q", r, got, escaped)
		}
	}
	// The character next above the C1 range, a no-break space, is text.
	if got := EscapeControl("a\xc2\xa0é密"); got != "a\xc2\xa0é密" {
		t.Errorf("EscapeControl of printable text = %q", got)
	}
}

// fields splits a sudo-format line the way a reader of it does: COMMAND is
// last, and everything from it on is the command.
func fields(line string) []string {
	head, command, found := strings.Cut(line, "COMMAND=")
	out := strings.Split(strings.TrimSuffix(head, " ; "), " ; ")
	if found {
		out = append(out, "COMMAND="+command)
	}
	return out
}

// No value can end its field and start another.
func TestSudoLineValuesCannotActAsSeparators(t *testing.T) {
	base := func() *Event {
		return &Event{Type: Accept, SubmitHost: "h", RunCwd: "/", RunUser: "root", Command: "/bin/true"}
	}
	for name, set := range fieldSetters {
		for _, value := range []string{
			"x ; USER=forged", "x ; ; USER=forged", " ; USER=forged", "; USER=forged",
			"x ;", "x ; ", ";", " ; ",
		} {
			plain, forged := base(), base()
			set(plain, "x")
			set(forged, value)
			want, got := fields(plain.SudoLine()), fields(forged.SudoLine())
			if len(got) != len(want) {
				t.Errorf("%s = %q adds or removes a field: %q", name, value, forged.SudoLine())
				continue
			}
			for _, field := range got {
				if strings.HasPrefix(field, ";") || strings.HasSuffix(field, " ;") {
					t.Errorf("%s = %q leaves a stray separator: %q", name, value, forged.SudoLine())
				}
			}
			if !strings.Contains(forged.SudoLine(), "#073") {
				t.Errorf("%s = %q: the semicolon is not shown as #073: %q", name, value, forged.SudoLine())
			}
		}
	}
}

// A semicolon that cannot be taken for the separator stays as C writes it, and
// so does the command, which is last and needs no more than C's quoting.
func TestSudoLineKeepsHarmlessSemicolons(t *testing.T) {
	e := &Event{
		Type: Accept, RunCwd: "/srv/a;b", RunUser: "x; y", RunGroup: "x ;y", Command: "/usr/bin/find",
		RunArgv: []string{"find", ".", "-exec", "rm", "{}", ";", "-name", "a ; b"},
	}
	want := "PWD=/srv/a;b ; USER=x; y ; GROUP=x ;y ; COMMAND=/usr/bin/find . -exec rm {} ; -name 'a ; b'"
	if got := e.SudoLine(); got != want {
		t.Errorf("SudoLine() = %q, want %q", got, want)
	}
}
