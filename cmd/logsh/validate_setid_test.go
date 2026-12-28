// SPDX-License-Identifier: Apache-2.0
package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -validate says which command_log_setid is in force while the command log is
// on, and nothing about it while it is off.
func TestValidateSaysWhichSetIDModeIsInForce(t *testing.T) {
	stdoutOf := func(t *testing.T, f func()) string {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = w
		f()
		os.Stdout = old
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for name, tc := range map[string]struct {
		yaml, want string
	}{
		"off":     {"", ""},
		"default": {"command_log: {enabled: true}\n", `command_log_setid is "release"`},
		"deny":    {"command_log: {enabled: true}\ncommand_log_setid: deny\n", `command_log_setid is "deny"`},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "logsh.yaml")
			if err := os.WriteFile(path, []byte("record_users: [root]\n"+tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			var out string
			captureStderr(t, func() {
				out = stdoutOf(t, func() { runValidate(path) })
			})
			if tc.want == "" && strings.Contains(out, "command_log_setid") || !strings.Contains(out, tc.want) {
				t.Errorf("output lacks %q or says too much:\n%s", tc.want, out)
			}
		})
	}
}
