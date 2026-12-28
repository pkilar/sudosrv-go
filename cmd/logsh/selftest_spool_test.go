// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -selftest gates enabling an account, so it fails on a spool that sessions
// would be refused for.
func TestSelftestFailsOnAnUntrustedSpool(t *testing.T) {
	for _, tc := range []struct {
		mode    os.FileMode
		trusted bool
	}{
		{0o777, false},
		{0o770, false},
		{os.ModeSticky | 0o733, true},
		{0o700, true},
	} {
		dir := t.TempDir()
		spool := filepath.Join(dir, "spool")
		if err := os.Mkdir(spool, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(spool, tc.mode); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(dir, "logsh.yaml")
		body := "record_users: [root]\nserver:\n  journal_directory: " + spool + "\n"
		if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var code int
		out := captureStderr(t, func() { code = runSelftest(config) })
		if failed := strings.Contains(out, "FAIL  journal_directory: spool "+spool); failed == tc.trusted {
			t.Errorf("mode %v: failed %v, want %v:\n%s", tc.mode, failed, !tc.trusted, out)
		} else if failed && code == exitOK {
			t.Errorf("mode %v: selftest passed", tc.mode)
		}
	}
}
