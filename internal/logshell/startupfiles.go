// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/startupfiles.go
package logshell

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
// a force_command section. A force-command in a certificate alone cannot be
// seen from this host.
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
	if !forced {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			warnings = append(warnings, fmt.Sprintf("cannot tell whether sshd forces %s, so the shell "+
				"startup files that would run before it are not checked: %v", EntryName, err))
		}
		return warnings
	}

	raw, err := os.ReadFile(passwdPath) // #nosec G304 -- PasswdPath, or a test's copy of it
	if err != nil {
		return append(warnings, fmt.Sprintf("cannot check the shells of the recorded accounts: %v", err))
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
