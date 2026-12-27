// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/invalid_utf8_test.go

package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// eventWithBytes has raw in every string a client supplies.
func eventWithBytes(raw string) *Event {
	return &Event{
		Type:       Reject,
		SubmitUser: "u" + raw,
		SubmitHost: "h" + raw,
		TTYName:    "/dev/t" + raw,
		RunChroot:  "/c" + raw,
		RunCwd:     "/w" + raw,
		RunUser:    "r" + raw,
		RunGroup:   "g" + raw,
		Command:    "/bin/x" + raw,
		RunArgv:    []string{"x", "a" + raw, "b " + raw, "'" + raw},
		RunEnv:     []string{"E=" + raw},
		SubmitEnv:  []string{"S=" + raw},
		Reason:     "why " + raw,
		ExitValue:  "1" + raw,
		Signal:     "SIG" + raw,
	}
}

// logged returns the record Log writes for e to a logfile.
func logged(t *testing.T, format string, e *Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.log")
	l := &Logger{}
	if err := l.Configure(Settings{
		Type: TypeLogfile, Format: format, FilePath: path, FileMode: 0o600,
		AcceptPriority: "notice", RejectPriority: "alert", AlertPriority: "alert",
	}); err != nil {
		t.Fatal(err)
	}
	l.Log(e)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSudoFormatWritesInvalidBytesInOctal(t *testing.T) {
	tests := map[string]struct{ raw, octal string }{
		"lone high byte":     {"\xff", "#377"},
		"truncated sequence": {"\xe2\x82", "#342#202"},
		"overlong encoding":  {"\xc0\xaf", "#300#257"},
		"surrogate encoding": {"\xed\xa0\x80", "#355#240#200"},
		"among valid text":   {"é\x80é\n", "é#200é#012"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := logged(t, FormatSudo, eventWithBytes(tt.raw))
			if !utf8.ValidString(got) || strings.ContainsRune(got, utf8.RuneError) {
				t.Errorf("record holds raw or replaced bytes: %q", got)
			}
			o := tt.octal
			for _, want := range []string{
				" : u" + o + " : why " + o + " ; ",
				"HOST=h" + o, "TTY=t" + o, "CHROOT=/c" + o, "PWD=/w" + o,
				"USER=r" + o, "GROUP=g" + o, "EXIT=1" + o, "SIGNAL=SIG" + o,
				"COMMAND=/bin/x" + o + " a" + o + " 'b " + o + "' \\'" + o + "\n",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("record lacks %q: %q", want, got)
				}
			}
		})
	}
}

func TestJSONFormatWritesInvalidBytesAsVisibleEscapes(t *testing.T) {
	tests := map[string]struct{ raw, text string }{
		"lone high byte":     {"\xff", `\xff`},
		"truncated sequence": {"\xe2\x82", `\xe2\x82`},
		"overlong encoding":  {"\xc0\xaf", `\xc0\xaf`},
		"surrogate encoding": {"\xed\xa0\x80", `\xed\xa0\x80`},
		"among valid text":   {"é\x80é", `é\x80é`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			e := eventWithBytes(tt.raw)
			got := logged(t, FormatJSON, e)
			if !utf8.ValidString(got) || strings.Contains(got, "\x5cufffd") {
				t.Errorf("record holds raw or replaced bytes: %q", got)
			}
			// The logfile sink puts its own prefix, ending in the escaped
			// submituser, in front of the object.
			_, object, ok := strings.Cut(got, "{")
			if !ok {
				t.Fatalf("no JSON object in %q", got)
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte("{"+object), &rec); err != nil {
				t.Fatalf("not JSON: %v: %q", err, object)
			}
			s := tt.text
			for key, want := range map[string]string{
				"submituser": "u" + s, "submithost": "h" + s, "ttyname": "/dev/t" + s,
				"runchroot": "/c" + s, "runcwd": "/w" + s, "runuser": "r" + s,
				"rungroup": "g" + s, "command": "/bin/x" + s, "reason": "why " + s,
				"exit_value": "1" + s, "signal": "SIG" + s,
			} {
				if rec[key] != want {
					t.Errorf("%s = %q, want %q", key, rec[key], want)
				}
			}
			for key, want := range map[string]struct {
				index int
				value string
			}{"runargv": {1, "a" + s}, "runenv": {0, "E=" + s}, "submitenv": {0, "S=" + s}} {
				list, ok := rec[key].([]any)
				if !ok || len(list) <= want.index || list[want.index] != want.value {
					t.Errorf("%s = %q, want element %d to be %q", key, rec[key], want.index, want.value)
				}
			}
			// The event belongs to the caller, who still needs the bytes.
			if e.Command != "/bin/x"+tt.raw || e.RunArgv[1] != "a"+tt.raw || e.RunEnv[0] != "E="+tt.raw {
				t.Errorf("JSONLine changed the event: %q %q %q", e.Command, e.RunArgv, e.RunEnv)
			}
		})
	}
}

func TestEscapeInvalidUTF8(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"empty":                     {"", ""},
		"valid text":                {"héllo 密码 \n", "héllo 密码 \n"},
		"a backslash is left alone": {`a\xff`, `a\xff`},
		"a real U+FFFD":             {"a" + string(utf8.RuneError), "a" + string(utf8.RuneError)},
		"every byte of a run":       {"\x80\xfe\xff", `\x80\xfe\xff`},
		"between valid runes":       {"é\xffé", `é\xffé`},
		"cut short at the end":      {"a\xf0\x9f\x98", `a\xf0\x9f\x98`},
		"NUL is valid":              {"a\x00\xff", "a\x00" + `\xff`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := EscapeInvalidUTF8(tt.in); got != tt.want {
				t.Errorf("EscapeInvalidUTF8(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestEscapeInvalidUTF8MapKeepsEveryEntry(t *testing.T) {
	in := map[string]any{
		// Three keys that are all written the same way once escaped.
		"a\xff\xfe":      "both raw",
		"a\xff" + `\xfe`: "first raw",
		`a\xff\xfe`:      "literal",
		"nil list":       []string(nil),
		"empty list":     []string{},
		"nested":         map[string]any{"k\xff": []any{"v\xff", int64(1), map[string]any{"d": "\xfe"}}},
		"number":         int64(7),
	}
	want := map[string]any{
		`a\xff\xfe`:   "literal",
		`a\xff\xfe#2`: "first raw",
		`a\xff\xfe#3`: "both raw",
		"nil list":    []string(nil),
		"empty list":  []string{},
		"nested":      map[string]any{`k\xff`: []any{`v\xff`, int64(1), map[string]any{"d": `\xfe`}}},
		"number":      int64(7),
	}
	if got := EscapeInvalidUTF8Map(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v, want %#v", got, want)
	}
	untouched := map[string]any{"k\xff": []any{"v\xff", int64(1), map[string]any{"d": "\xfe"}}}
	if !reflect.DeepEqual(in["nested"], untouched) || in["a\xff\xfe"] != "both raw" {
		t.Errorf("the input was changed: %q", in)
	}
}
