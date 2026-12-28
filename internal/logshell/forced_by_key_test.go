// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/forced_by_key_test.go
package logshell

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A key's command="...logsh-entry" forces logsh for its account alone, and the
// account's shell then runs its startup files first, as under sshd_config's
// ForceCommand.
func TestAKeyThatForcesLogshIsSeen(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer)))
	const forced = `command="/usr/sbin/logsh-entry" `
	regular := func(content string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) { writeFileMode(t, path, content, 0o600) }
	}
	for name, tc := range map[string]struct {
		make  func(t *testing.T, path string)
		warns bool
	}{
		"forced":            {regular(forced + key + "\n"), true},
		"after other lines": {regular("# a comment\nnot a key\n" + key + "\nrestrict," + forced + key + "\n"), true},
		"in capitals":       {regular(`COMMAND="/usr/sbin/logsh-entry" ` + key + "\n"), true},
		"another command":   {regular(`command="/bin/true" ` + key + "\n"), false},
		"no command":        {regular(key + " logsh-entry\n"), false},
		"commented out":     {regular("#" + forced + key + "\n"), false},
		"no file":           {func(*testing.T, string) {}, false},
		"a link, which is not read": {func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "keys")
			regular(forced+key+"\n")(t, target)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, false},
		"a FIFO, which is not waited for": {func(t *testing.T, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			tc.make(t, filepath.Join(home, ".ssh", "authorized_keys"))
			cfg := DefaultConfig()
			cfg.RecordUsers = []string{"root", "other"}
			passwd, sshd := hostFiles(t, "root:x:0:0::"+home+":/bin/zsh\n"+
				passwdLine("other", "1001", "/bin/zsh"), "PermitRootLogin yes\n", "")

			got := cfg.ForcedCommandWarnings(sshd, passwd)

			if tc.warns && (len(got) != 1 || !strings.Contains(got[0], "record_users[root]")) {
				t.Errorf("warnings = %q, want root alone", got)
			}
			if !tc.warns && len(got) != 0 {
				t.Errorf("warnings = %q, want none", got)
			}
		})
	}
}
