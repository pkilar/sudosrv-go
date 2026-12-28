// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/startup_files_test.go
package logshell

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hostFiles writes a passwd file and an sshd configuration, the latter with one
// included file.
func hostFiles(t *testing.T, passwd, sshd, included string) (passwdPath, sshdPath string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("extra.conf", included)
	return write("passwd", passwd), write("sshd_config", sshd)
}

func passwdLine(name, uid, shell string) string {
	return name + ":x:" + uid + ":" + uid + "::/home/" + name + ":" + shell + "\n"
}

const forcesEntry = "Match User root\n    ForceCommand /usr/sbin/logsh-entry\n"

func TestShellsThatRunStartupFilesBeforeAForcedCommandAreNamed(t *testing.T) {
	for shell, want := range map[string]string{
		"/bin/zsh":          "~/.zshenv",
		"/usr/bin/zsh-5.9":  "~/.zshenv",
		"/bin/rzsh":         "~/.zshenv",
		"/bin/csh":          "~/.cshrc",
		"/usr/bin/bsd-csh":  "~/.cshrc",
		"/bin/tcsh":         "~/.tcshrc",
		"/usr/bin/fish":     "config.fish",
		"/bin/bash":         "SSH_SOURCE_BASHRC does under sshd, and logsh cannot tell",
		"/bin/rbash":        "SSH_SOURCE_BASHRC",
		"/bin/sh":           "",
		"/bin/dash":         "",
		"":                  "",
		"/sbin/nologin":     "",
		"/usr/sbin/lzsh":    "", // a logsh link: sshd starts logsh itself
		"/usr/sbin/lbash":   "",
		"/opt/bin/mybash.x": "",
	} {
		t.Run(shell, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.RecordUsers = []string{"root"}
			passwd, sshd := hostFiles(t, passwdLine("root", "0", shell), forcesEntry, "")
			got := strings.Join(cfg.ForcedCommandWarnings(sshd, passwd), "\n")
			if want == "" && got != "" {
				t.Errorf("warned %q, want nothing", got)
			}
			if want != "" && (!strings.Contains(got, "record_users[root]") || !strings.Contains(got, want)) {
				t.Errorf("warned %q, want root's shell named with %q", got, want)
			}
		})
	}
}

func TestOnlyRecordedAccountsAreNamed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RecordUsers = []string{"root", "1002"}
	passwd, sshd := hostFiles(t, passwdLine("root", "0", "/bin/zsh")+passwdLine("alice", "1001", "/bin/zsh")+
		passwdLine("bob", "1002", "/bin/zsh")+"broken line\n", forcesEntry, "")
	got := cfg.ForcedCommandWarnings(sshd, passwd)
	if len(got) != 2 || !strings.Contains(got[0], "[root]") || !strings.Contains(got[1], "[bob]") {
		t.Errorf("warnings = %q, want root and bob", got)
	}
}

func TestForcedCommandIsRecognised(t *testing.T) {
	for name, tc := range map[string]struct {
		sshd, included string
		section        bool
		warns          bool
	}{
		"in a Match block":          {sshd: forcesEntry, warns: true},
		"for everyone":              {sshd: "ForceCommand /usr/sbin/logsh-entry\n", warns: true},
		"in any case, with =":       {sshd: "forcecommand=/usr/sbin/logsh-entry\n", warns: true},
		"in an included file":       {sshd: "Include extra.conf\n", included: forcesEntry, warns: true},
		"by force_command":          {sshd: "PermitRootLogin yes\n", section: true, warns: true},
		"not at all":                {sshd: "PermitRootLogin yes\n"},
		"commented out":             {sshd: "# ForceCommand /usr/sbin/logsh-entry\n"},
		"another command is forced": {sshd: "ForceCommand internal-sftp\n"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.RecordUsers = []string{"root"}
			if tc.section {
				cfg.ForceCommand.Shell = "/bin/bash"
			}
			passwd, sshd := hostFiles(t, passwdLine("root", "0", "/bin/zsh"), tc.sshd, tc.included)
			if got := cfg.ForcedCommandWarnings(sshd, passwd); (len(got) != 0) != tc.warns {
				t.Errorf("warnings = %q, want some: %v", got, tc.warns)
			}
		})
	}
}

// A file that cannot be read leaves the question open, and says so.
func TestUncheckedStartupFilesAreReported(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RecordUsers = []string{"root"}
	passwd, sshd := hostFiles(t, passwdLine("root", "0", "/bin/zsh"), "Include extra.conf\n", forcesEntry)
	missing := filepath.Join(filepath.Dir(sshd), "absent")

	if got := cfg.ForcedCommandWarnings(missing, passwd); len(got) != 0 {
		t.Errorf("a host without sshd: warnings = %q, want none", got)
	}
	if got := cfg.ForcedCommandWarnings(sshd, missing); len(got) != 1 || !strings.Contains(got[0], "cannot check the shells") {
		t.Errorf("no passwd file: warnings = %q", got)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	if err := os.Chmod(sshd, 0); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ForcedCommandWarnings(sshd, passwd); len(got) != 1 || !strings.Contains(got[0], "cannot tell whether sshd forces") {
		t.Errorf("unreadable sshd_config: warnings = %q", got)
	}
}

// The hazard the warning is about: the account's zsh runs ~/.zshenv, which
// replaces the command sshd forced.
func TestZshRunsItsStartupFileInPlaceOfTheForcedCommand(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh is not installed")
	}
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte("echo from-zshenv; exit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), zsh, "-c", "echo forced-command")
	cmd.Env = []string{"HOME=" + home}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "from-zshenv\n" {
		t.Errorf("zsh printed %q, want only what its startup file ran", out)
	}
}
