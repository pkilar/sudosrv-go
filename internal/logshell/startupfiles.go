// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/startupfiles.go
package logshell

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// sshd starts a forced command as "$SHELL -c command", with the account's own
// shell. Whatever that shell reads first belongs to the account, runs before
// logsh does and can run something else in its place.

// startupFileOfShell says what the shell of this name reads before running -c,
// or "" for one that reads nothing of the account's.
func startupFileOfShell(name string) string {
	switch {
	case strings.HasPrefix(name, "zsh") || name == "rzsh":
		return "reads ~/.zshenv first"
	case name == "tcsh":
		return "reads ~/.tcshrc or ~/.cshrc first"
	case name == "csh" || name == "bsd-csh":
		return "reads ~/.cshrc first"
	case name == "fish":
		return "reads ~/.config/fish/config.fish first"
	case name == "bash" || name == "rbash":
		return "may read ~/.bashrc first: a bash built with SSH_SOURCE_BASHRC does under sshd, " +
			"and logsh cannot tell how this one was built"
	}
	return ""
}

// ForcedCommandWarnings names the recorded accounts whose shell can run a file
// of theirs before a forced command reaches logsh. The forced command counts as
// in use when sshd_config forces logsh-entry anywhere, or the configuration has
// a force_command section, and for one account when a key in its
// ~/.ssh/authorized_keys forces it, which is seen only by a caller that can read
// the file. A force-command in a certificate alone cannot be seen from this
// host.
//
// An account whose shell is a logsh link is not named: sshd starts the forced
// command through logsh itself. Only accounts in the passwd file are known.
func (c *Config) ForcedCommandWarnings(sshdConfigPath, passwdPath string) []string {
	forced := c.ForceCommand.Shell != "" || len(c.ForceCommand.Routes) > 0
	var warnings []string
	err := walkSshdConfig(sshdConfigPath, func(keyword string, args []string) bool {
		if keyword != "forcecommand" || !strings.Contains(strings.Join(args, " "), EntryName) {
			return false
		}
		forced = true
		return true
	})
	if !forced && err != nil && !errors.Is(err, fs.ErrNotExist) {
		warnings = append(warnings, fmt.Sprintf("cannot tell whether sshd forces %s, so the shell "+
			"startup files that would run before it are not checked: %v", EntryName, err))
	}

	raw, err := os.ReadFile(passwdPath) // #nosec G304 -- PasswdPath, or a test's copy of it
	if err != nil {
		if forced {
			warnings = append(warnings, fmt.Sprintf("cannot check the shells of the recorded accounts: %v", err))
		}
		return warnings
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || !c.ShouldRecord(fields[0], uid) {
			continue
		}
		name := filepath.Base(fields[6])
		if _, logsh := c.Shells[name]; logsh {
			continue
		}
		if !forced && !keyForcesEntry(filepath.Join(fields[5], ".ssh", "authorized_keys")) {
			continue
		}
		if reads := startupFileOfShell(name); reads != "" {
			warnings = append(warnings, fmt.Sprintf("record_users[%s]: the shell %s %s, so the account "+
				"can run something else before a forced %s is recorded; record it in login-shell "+
				"mode, or give it a shell that reads no file of its own (/bin/sh) and name the "+
				"interactive one in force_command.shell (docs/logsh-forcecommand.md)",
				fields[0], fields[6], reads, EntryName))
		}
	}
	return warnings
}

// maxAuthorizedKeys bounds what is read of an account's file.
const maxAuthorizedKeys = 1 << 20

// keyForcesEntry reports whether a key in the authorized_keys file at path has
// a command option naming logsh-entry. The file is the account's and the caller
// may be root: a symbolic link is not followed, and nothing but a regular file
// is read.
func keyForcesEntry(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- read only, and nothing of it is shown
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAuthorizedKeys))
	if err != nil {
		return false
	}
	for len(raw) > 0 {
		_, _, options, rest, err := ssh.ParseAuthorizedKey(raw)
		if err != nil {
			return false
		}
		if slices.ContainsFunc(options, func(option string) bool {
			name, command, _ := strings.Cut(option, "=")
			return strings.EqualFold(name, "command") && strings.Contains(command, EntryName)
		}) {
			return true
		}
		raw = rest
	}
	return false
}
