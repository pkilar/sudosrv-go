// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/nested.go
package logshell

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Nesting detection: is something already recording these keystrokes?
//
// The case that matters is `sudo -i`. sudo runs the target account's passwd
// shell, so once logsh IS that shell the same session gets recorded twice --
// three times when the invoking account also uses logsh:
//
//	sshd pty -> logsh(alice) -> bash -> sudo -i -> logsh(root) -> bash
//	            ^^^^^^^^^^^^ transcript   ^^^^^^ transcript  ^^^^ transcript
//
// Four pseudo-terminals for one session, the same bytes stored three times, and
// the keystroke-timing regression from raw mode stacked at every layer.

// NestingKind is what, if anything, already has this session covered.
type NestingKind int

const (
	// NestedNone: logsh is the outermost recorder.
	NestedNone NestingKind = iota
	// NestedLogsh: another logsh, among this process's ancestors and running as
	// the same user, has said that it is recording this process's standard
	// input, output and error. See DetectNesting.
	NestedLogsh
	// NestedSudo: sudo is in the chain. AMBIGUOUS: sudo records I/O only when
	// the matched sudoers rule says log_output, and nothing visible from here
	// reveals whether it did. See Config.NestedSessions.
	NestedSudo
)

func (k NestingKind) String() string {
	switch k {
	case NestedLogsh:
		return "logsh"
	case NestedSudo:
		return "sudo"
	default:
		return "none"
	}
}

// Nesting is what detection found.
type Nesting struct {
	Kind NestingKind
	// ParentSession is the enclosing logsh's UUID when there is one, so the
	// inner record can name the outer session.
	ParentSession string
	// SudoUser and friends describe who escalated. Empty / -1 when unknown.
	SudoUser string
	SudoUID  int
	SudoGID  int

	// sudoUIDs are the real user ids of the verified sudo processes above this
	// one: the kernel's account of who ran sudo.
	sudoUIDs []int
}

// LogshSessionEnv carries the enclosing session's UUID to child processes.
//
// It is for correlation by whatever runs in the session. logsh itself never
// reads it: it is an environment variable, which the recorded user sets at will.
const LogshSessionEnv = "LOGSH_SESSION"

// DetectNesting reports whether something is already recording this session.
//
// The answer can switch recording off and can name somebody else as the person
// at the keyboard, so nothing the session's user can simply assert counts
// towards it: not an environment variable, and not a process name. A sudo
// ancestor is recognised by being the sudo binary itself. A logsh ancestor
// counts only when it is this very binary, running as this user, and answers
// that it is recording the streams this process holds (see recorderBeacon).
// Whatever cannot be verified is treated as absent, and the session is recorded.
func DetectNesting() Nesting {
	// sudo sets these AFTER env_reset, so unlike most of the environment they
	// do survive an escalation. They are still only environment variables: see
	// ApplyNesting for when they are believed.
	//
	// envInt reports -1 when the variable is unset or unparseable, which is the
	// "unknown" that Nesting documents -- so these need no -1 initializer.
	n := Nesting{
		SudoUser: os.Getenv("SUDO_USER"),
		SudoUID:  envInt("SUDO_UID"),
		SudoGID:  envInt("SUDO_GID"),
	}
	walkAncestry(&n)
	return n
}

func envInt(key string) int {
	v, err := strconv.Atoi(os.Getenv(key))
	if err != nil {
		return -1
	}
	return v
}

// maxAncestryDepth bounds the walk. Nothing legitimate is 32 processes deep, and
// a cycle in a hand-crafted /proc must not hang a login.
const maxAncestryDepth = 32

// walkAncestry looks for sudo or a recording logsh among this process's
// ancestors and fills in what it finds.
//
// The nearer ancestor wins, which is what makes `logsh -> sudo -> logsh` report
// sudo rather than the outer logsh: sudo is the thing immediately above us, and
// it is the one whose recording decision is in question. A logsh that is not
// recording what we hold is not a recorder, and the walk goes on past it.
func walkAncestry(n *Nesting) {
	pid := os.Getppid()
	for range maxAncestryDepth {
		if pid <= 1 {
			return
		}
		if isSudoProcess(pid) {
			n.Kind = NestedSudo
			n.sudoUIDs = sudoRealUIDs(pid)
			return
		}
		if session, ok := enclosingRecorder(pid); ok {
			n.Kind, n.ParentSession = NestedLogsh, session
			return
		}
		_, ppid, ok := procInfo(pid)
		if !ok {
			return
		}
		pid = ppid
	}
}

// procInfo returns a process's comm and parent pid.
//
// Both come from /proc/<pid>/stat, which is world-readable, so the walk can
// pass through processes of other users. comm is whatever its process says it
// is and identifies nothing.
func procInfo(pid int) (comm string, ppid int, ok bool) {
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", 0, false
	}
	// Field 2 is the executable name in parentheses and may itself contain
	// spaces and brackets, so it is delimited from the LAST ')' rather than by
	// splitting the line.
	open := bytes.IndexByte(raw, '(')
	closeIdx := bytes.LastIndexByte(raw, ')')
	if open < 0 || closeIdx < open {
		return "", 0, false
	}
	comm = string(raw[open+1 : closeIdx])

	rest := strings.Fields(string(raw[closeIdx+1:]))
	if len(rest) < 2 {
		return comm, 0, false
	}
	ppid, err = strconv.Atoi(rest[1]) // state, ppid
	if err != nil {
		return comm, 0, false
	}
	return comm, ppid, true
}

// Nesting mode values for Config.NestedSessions.
const (
	NestedModeRecord   = "record"
	NestedModeMetadata = "metadata"
	NestedModeSkip     = "skip"
)

// Mode returns what to do about this nesting.
//
// NestedLogsh always skips, whatever the setting says. There is no ambiguity to
// hedge against: the enclosing logsh is definitely capturing these bytes,
// because they physically pass through its pseudo-terminal on the way here.
// Recording them again buys nothing and costs another pty layer.
func (c *Config) NestedMode(n Nesting) string {
	switch n.Kind {
	case NestedNone:
		return NestedModeRecord
	case NestedLogsh:
		return NestedModeSkip
	default:
		if c.NestedSessions == "" {
			return NestedModeRecord
		}
		return c.NestedSessions
	}
}

// TTYNameOf resolves the terminal behind a descriptor, for metadata records made
// without allocating a pty of our own.
func TTYNameOf(fd uintptr) string {
	name, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10))
	if err != nil || !strings.HasPrefix(name, "/dev/") {
		return ""
	}
	return filepath.Clean(name)
}
