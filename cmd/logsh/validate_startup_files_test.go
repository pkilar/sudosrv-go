// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -validate names a recorded account whose shell can get ahead of a forced
// command, and it stays a warning.
func TestValidateWarnsOfStartupFilesBeforeAForcedCommand(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config := write("logsh.yaml", "record_users: [root]\n")
	oldSshd, oldPasswd := sshdConfigPath, passwdPath
	t.Cleanup(func() { sshdConfigPath, passwdPath = oldSshd, oldPasswd })
	sshdConfigPath = write("sshd_config", "ForceCommand /usr/sbin/logsh-entry\n")

	for shell, warns := range map[string]bool{"/bin/zsh": true, "/bin/sh": false} {
		passwdPath = write("passwd", "root:x:0:0::/root:"+shell+"\n")
		out := captureStderr(t, func() { runValidate(config) })
		if got := strings.Contains(out, "warn  record_users[root]: the shell "+shell); got != warns {
			t.Errorf("shell %s: warned %v, want %v:\n%s", shell, got, warns, out)
		}
	}
}
