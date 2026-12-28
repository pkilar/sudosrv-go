// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_release.go
package logshell

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RELEASING A PROCESS, AND TAKING IT BACK. A process about to execute a
// privileged program is let go before the exec (see exectrace_setuid.go). The
// exec can still fail, with an oversized environment for one, and the program
// that stays is then one that has to be traced. So the tracer watches what
// becomes of the exec and attaches again if it failed.
//
// Where nobody else can notice, a SIGSTOP is queued before letting go. It takes
// effect when execve returns, however it returns, so the process runs nothing
// between a failed exec and being traced again. A parent that waits for stopped
// children, as a shell with job control does, would see it, so a process in a
// process group apart from its parent's is watched without being stopped, and
// what it does right after a failed exec can be missed.

const (
	// releaseDeadline bounds the wait to learn what became of an exec.
	releaseDeadline = 2 * time.Second
	// releasePollInterval is how often a released process is looked at.
	releasePollInterval = 200 * time.Microsecond
)

// releaseDetached is a seam through which tests keep the tracer from looking at
// a process it has just let go of.
var releaseDetached = func() {}

// execABI is how one system call ABI runs a program: the numbers of execve and
// execveat, and the size of the pointers in an argument vector.
type execABI struct {
	execve, execveat uint64
	word             int
}

// abiOf is the ABI of a system call as PTRACE_GET_SYSCALL_INFO reports it. A
// 32-bit program on a 64-bit kernel numbers its calls differently: its execve
// is 11, and its 59 is not an exec at all.
func abiOf(arch uint32) execABI {
	switch arch {
	case unix.AUDIT_ARCH_X86_64:
		return execABI{59, 322, 8}
	case unix.AUDIT_ARCH_AARCH64:
		return execABI{221, 281, 8}
	case unix.AUDIT_ARCH_I386:
		return execABI{11, 358, 4}
	case unix.AUDIT_ARCH_ARM:
		return execABI{11, 387, 4}
	}
	// An architecture that runs no other ABI that is known of here.
	return execABI{unix.SYS_EXECVE, unix.SYS_EXECVEAT, strconv.IntSize / 8}
}

// releasedExec is a process the tracer let go of so that it could execute a
// privileged program, until it is known what became of that.
type releasedExec struct {
	tid, pid  int // the thread that execs, and its process
	ev        ExecEvent
	privilege string
	target    string // the program it is about to run
	exe       string // the program it ran before
	creds     string // its credentials before
	abi       execABI
	held      bool // a SIGSTOP waits for it at the end of the execve
	deadline  time.Time
}

type execResult int

const (
	execPending execResult = iota
	execRan                // the program runs, or the process is gone
	execFailed             // the old program is still there
	execUnknown
)

// releaseSetuidExec detaches the tracee if it is stopped on entry to an execve
// of a program that would gain privilege. top is the session's own process.
func releaseSetuidExec(tid, top int) (*releasedExec, error) {
	entry, err := getSyscallEntry(tid)
	if err != nil || entry.op != syscallInfoEntry {
		return nil, err
	}
	abi := abiOf(entry.arch)
	path, argv, ok := execPath(tid, abi, entry)
	if !ok {
		return nil, nil
	}
	privilege := privilegeOf(path)
	if privilege == "" {
		return nil, nil
	}
	// The process id, not the thread's: a thread that execs takes it over, and
	// it can only be asked for while the thread still has its own.
	pid := processID(tid)
	r := &releasedExec{tid: tid, pid: pid, privilege: privilege, abi: abi, creds: credentials(pid),
		ev: ExecEvent{PID: pid}}
	r.ev.Argv, r.ev.Cut = peekArgv(tid, argv, abi.word)
	if exe, err := filepath.EvalSymlinks(path); err == nil {
		r.ev.Exe, r.target = exe, exe
	}
	// Unreadable is fine: nothing then matches it, and the credentials tell.
	r.exe, _ = os.Readlink("/proc/" + strconv.Itoa(tid) + "/exe")
	r.held = (pid == top || sharesParentsGroup(pid)) && unix.Tgkill(pid, tid, syscall.SIGSTOP) == nil
	if err := ptraceRaw(syscall.PTRACE_DETACH, tid, 0, 0); err != nil {
		return nil, nil // it is gone
	}
	releaseDetached()
	r.deadline = time.Now().Add(releaseDeadline)
	return r, nil
}

func sharesParentsGroup(pid int) bool {
	parent, err := strconv.Atoi(procStatus(pid, "PPid"))
	if err != nil {
		return false
	}
	own, ownErr := unix.Getpgid(pid)
	its, itsErr := unix.Getpgid(parent)
	return ownErr == nil && itsErr == nil && own == its
}

// credentials is what an exec that grants privilege changes. It can be read of
// any process, a privileged one included, until the process has been reaped.
func credentials(pid int) string {
	return procStatus(pid, "Uid") + "/" + procStatus(pid, "Gid") + "/" + procStatus(pid, "CapPrm")
}

// currentSyscall is the system call thread tid is blocked in. ok is false for
// one that is running, is not in a call, or may not be asked.
func currentSyscall(tid int) (nr uint64, ok bool) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/syscall")
	if err != nil {
		return 0, false
	}
	first, _, _ := strings.Cut(string(raw), " ")
	nr, err = strconv.ParseUint(strings.TrimSpace(first), 10, 64)
	return nr, err == nil
}

// result says what has become of the exec so far.
func (r *releasedExec) result() execResult {
	now := credentials(r.pid)
	if now == "//" || now != r.creds {
		return execRan // gone, or privileged
	}
	state := procStatus(r.tid, "State")
	if state == "" || strings.HasPrefix(state, "Z") {
		// A thread that execs gives up its id, and a zombie runs nothing.
		return execRan
	}
	// The thread's, since the first thread of a process may have ended.
	exe, err := os.Readlink("/proc/" + strconv.Itoa(r.tid) + "/exe")
	switch {
	case errors.Is(err, fs.ErrPermission), errors.Is(err, fs.ErrNotExist):
		return execRan
	case err == nil && exe == r.target && exe != r.exe:
		return execRan // without privilege, but it is the program that runs
	case strings.HasPrefix(state, "T"):
		return execFailed // stopped on the way back from execve
	}
	nr, ok := currentSyscall(r.tid)
	inExec := ok && (nr == r.abi.execve || nr == r.abi.execveat)
	switch {
	case ok && !inExec:
		return execFailed // it has gone on to something else
	case time.Now().Before(r.deadline):
		return execPending
	case inExec:
		return execUnknown
	}
	// Running all this time under the program and the credentials it had.
	return execFailed
}

// resume lets a process held for the exec go on.
func (r *releasedExec) resume() {
	if r.held {
		_ = unix.Kill(r.pid, syscall.SIGCONT)
	}
}

// abandoned is the record of an exec the tracer has to stop watching. It waits,
// for no longer than the release's deadline, to learn whether the program ran.
// A failed one is not traced again, so no more is said of it than that.
func (r *releasedExec) abandoned(top bool) ExecEvent {
	result := r.result()
	for result == execPending {
		time.Sleep(releasePollInterval)
		result = r.result()
	}
	if result == execFailed {
		result = execUnknown
	}
	r.resume()
	return r.event(result, top)
}

// event is the record of the exec, given what became of it. top says that the
// process is the session's own.
func (r *releasedExec) event(result execResult, top bool) ExecEvent {
	ev := r.ev
	ends := "; the command log of this process ends here"
	if top {
		ends = "; the command log ends here"
	}
	switch result {
	case execFailed:
		ev.Failed = r.privilege + " program"
	case execUnknown:
		ev.Unfollowed = r.privilege + " program; whether it ran is not known and the process is not traced again" + ends
	default:
		ev.Unfollowed = r.privilege + " program"
		if top {
			ev.Unfollowed += "; it replaced the session's shell, so the command log ends here"
		}
	}
	return ev
}
