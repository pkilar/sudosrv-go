// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/killgroup.go
package logshell

import (
	"log/syslog"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// A session with no terminal shares logsh's process group, so only the shell
// itself could be killed, and what it had started would live on. Under
// fail_closed, where a session may have to be killed whole, its shell is
// therefore started in a group of its own.

// hasControllingTerminal reports whether this process has a terminal that a
// child outside its process group would be a background job of. A variable so
// that tests can choose.
var hasControllingTerminal = func() bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
}

// groupChild gives the shell of a session with no terminal a process group of
// its own, if it may be killed for want of a record and can have one. sshd
// gives such a session no controlling terminal; where there is one, a shell in
// another group could not read from it, so it stays in logsh's.
func (spec RunSpec) groupChild(cmd *exec.Cmd) bool {
	// Certificate expiry gives the child a whole session, which does as well.
	if !spec.Config.FailClosed || !spec.ExpiryDeadline.IsZero() || hasControllingTerminal() {
		return false
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return true
}

// killCommand kills the command of a session with no terminal: its process
// group where it has one of its own, and otherwise the processes descended from
// it, which misses those whose parent has already gone.
func (l sessionLeader) killCommand(ownGroup bool) {
	expiryAuditf(syslog.LOG_WARNING, "session_recording_killed pid=%d", l.pid)
	if ownGroup {
		// Even when the command itself has been collected: what it left in the
		// group goes too, and the number is not reused while the group has a
		// member.
		_ = syscall.Kill(-l.pid, syscall.SIGKILL)
		return
	}
	// The number is the child's for as long as it is not collected.
	if l.unreaped() {
		killDescendants(l.pid)
	}
}

// killDescendants freezes root and everything descended from it, so that none
// can start another, and then kills them.
func killDescendants(root int) {
	// ESRCH only, throughout: the process has gone by itself.
	_ = syscall.Kill(root, syscall.SIGSTOP)
	found := map[int]bool{root: true}
	for more := true; more; {
		more = false
		entries, err := os.ReadDir(procRoot)
		if err != nil {
			break
		}
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil || found[pid] {
				continue
			}
			if _, parent, ok := procInfo(pid); ok && found[parent] {
				_ = syscall.Kill(pid, syscall.SIGSTOP)
				found[pid], more = true, true
			}
		}
	}
	for pid := range found {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}
