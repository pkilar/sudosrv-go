// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/breakglass.go
package logshell

import (
	"fmt"
	"log/syslog"
	"os"
	"path/filepath"
	"syscall"
)

// SyslogTag identifies logsh's own alerts. It is deliberately NOT "sudo": these
// are the recorder complaining about itself, not session audit records, and a
// site's rules for the audit stream should not have to filter them out.
const SyslogTag = "logsh"

// Alertf reports a recording failure to local syslog and to the terminal.
//
// Local syslog is the destination on purpose. Every situation this function
// exists for is one where the log server could not be reached, so routing these
// through the log server would deliver exactly nothing exactly when it matters.
//
// A failure to reach syslog is swallowed rather than escalated: this is already
// the error path, and there is nowhere left to report to. The terminal message
// still goes out.
func Alertf(p syslog.Priority, format string, args ...any) {
	// What is reported quotes log servers and the files of other accounts.
	msg := Printable(fmt.Sprintf(format, args...))
	if w, err := syslog.New(p|syslog.LOG_AUTHPRIV, SyslogTag); err == nil {
		_, _ = w.Write([]byte(msg))
		_ = w.Close()
	}
	fmt.Fprintf(os.Stderr, "logsh: %s\n", msg)
}

// FallbackConfig is what logsh runs under when its configuration cannot be
// loaded: the built-in defaults, so that nothing is taken from a file that could
// not be vouched for. They fail closed, which leaves the break-glass marker at
// the built-in path as the only way in.
//
// Loading a configuration proves that only root can change its directory. No
// such proof exists here, so BreakGlassActive checks the marker's directory too.
func FallbackConfig() *Config {
	cfg := DefaultConfig()
	cfg.fallback = true
	return cfg
}

// BreakGlassPath returns the marker path to consult.
//
// cfg may be nil or name no marker, and then the compiled-in default is used.
// Without that a syntax error in logsh.yaml would disable the very escape hatch
// that exists to recover from a syntax error in logsh.yaml.
func BreakGlassPath(cfg *Config) string {
	if cfg != nil && cfg.BreakGlassMarker != "" {
		return cfg.BreakGlassMarker
	}
	return DefaultConfig().BreakGlassMarker
}

// BreakGlassActive reports whether the marker file is present and trustworthy.
//
// The marker forces fail-open, so it is itself a way to disable recording. It is
// honoured only when root owns it and no one else can write it -- otherwise any
// user who could create the file could opt themselves out of being recorded,
// which would make the whole mechanism decorative.
//
// Without a loaded configuration (cfg nil or from FallbackConfig) the marker's
// directory must also be one that only root can write. Anyone who can write it
// could otherwise rename a root-owned file, the configuration itself for one,
// to the marker's name.
//
// A marker that exists but fails those checks is reported as INACTIVE and
// alerted about loudly. Silently treating it as absent would leave an
// administrator convinced they had opened the escape hatch when they had not.
func BreakGlassActive(cfg *Config) bool {
	path := BreakGlassPath(cfg)
	if path == "" {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil {
		return false // absent is the normal case, and not noteworthy
	}
	if st.Mode()&os.ModeSymlink != 0 {
		Alertf(syslog.LOG_CRIT, "break-glass marker %s is a symlink and was ignored; "+
			"replace it with a real root-owned file", path)
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if sys.Uid != 0 || st.Mode().Perm()&0022 != 0 {
		Alertf(syslog.LOG_CRIT, "break-glass marker %s is owned by uid %d with mode %04o and was "+
			"IGNORED; it must be root-owned and not group- or world-writable, or any user could "+
			"switch off their own recording", path, sys.Uid, st.Mode().Perm())
		return false
	}
	if cfg != nil && !cfg.fallback {
		return true
	}
	dir := filepath.Dir(path)
	st, err = os.Stat(dir)
	if err != nil {
		Alertf(syslog.LOG_CRIT, "break-glass marker %s was IGNORED: its directory cannot be checked: %v", path, err)
		return false
	}
	sys, ok = st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if sys.Uid != 0 || st.Mode().Perm()&0022 != 0 {
		Alertf(syslog.LOG_CRIT, "break-glass marker %s was IGNORED: with no usable configuration, "+
			"its directory %s must be root-owned and not group- or world-writable, and it is owned "+
			"by uid %d with mode %04o", path, dir, sys.Uid, st.Mode().Perm())
		return false
	}
	return true
}

// BreakGlassBanner is shown on the terminal when a session proceeds unrecorded
// because the marker is in place. It is deliberately loud: an administrator who
// forgets to remove the marker has silently disabled auditing for the fleet, and
// the only thing standing between that and a quiet six-month gap is somebody
// noticing this text.
const BreakGlassBanner = `
*******************************************************************************
*  SESSION RECORDING IS DISABLED on this host (break-glass marker present).    *
*  This session is NOT being recorded. Remove the marker to restore auditing.  *
*******************************************************************************
`
