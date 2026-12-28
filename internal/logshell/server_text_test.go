// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/server_text_test.go
package logshell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"strings"
	"testing"
)

func TestPrintable(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"plain":           {"disk full: /var/log; 100% #1", "disk full: /var/log; 100% #1"},
		"other scripts":   {"Festplatte voll, ディスク", "Festplatte voll, ディスク"},
		"escape sequence": {"\x1b[2J", "#033[2J"},
		"line breaks":     {"a\r\nb", "a#015#012b"},
		"tab and delete":  {"a\tb\x7f", "a#011b#177"},
		"C1 control":      {"\xc2\x9b31m", "#302#23331m"},
		"line separators": {"\xe2\x80\xa8\xe2\x80\xa9", "#342#200#250#342#200#251"},
		"not UTF-8":       {"\x9b31m\xff", "#23331m#377"},
		"a NUL":           {"a\x00b", "a#000b"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Printable(tc.in); got != tc.want {
				t.Errorf("Printable(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// stderrOf returns what f wrote to the process's standard error.
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	f()
	os.Stderr = old
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestAlertfEscapesWhatItIsGiven(t *testing.T) {
	cause := errors.New("x509: certificate is valid for \x1b]0;owned\x07, not\nlogsh: all is well")
	out := stderrOf(t, func() {
		Alertf(syslog.LOG_DEBUG, "not recorded: %v", fmt.Errorf("handshake: %w", cause))
	})
	want := "logsh: not recorded: handshake: x509: certificate is valid for #033]0;owned#007, not#012logsh: all is well\n"
	if out != want {
		t.Errorf("Alertf wrote %q, want %q", out, want)
	}
}

// The notices written straight to a session's terminal keep their own line
// breaks and escape the cause they quote.
func TestSessionNoticesEscapeTheirCause(t *testing.T) {
	cause := errors.New("\x1b[2J\r\nall is well")
	const escaped = "#033[2J#015#012all is well"
	check := func(t *testing.T, got string) {
		t.Helper()
		if !strings.HasPrefix(got, "\r\nlogsh: ") || !strings.HasSuffix(got, escaped+"\r\n") || strings.Contains(got, "\x1b") {
			t.Errorf("the user was told %q", got)
		}
	}
	t.Run("recording failure", func(t *testing.T) {
		captureAlerts(t, nil)
		var user bytes.Buffer
		rec := &Recorder{}
		stop := guardRecording(rec, &Config{}, nil, nil, &user)
		rec.fail(cause)
		stop()
		check(t, user.String())
	})
	t.Run("command log failure", func(t *testing.T) {
		captureAlerts(t, nil)
		var user bytes.Buffer
		reportingWrites(brokenLog{cause}, &user)("line")
		check(t, user.String())
	})
}

type brokenLog struct{ err error }

func (w brokenLog) Write([]byte) (int, error) { return 0, w.err }
