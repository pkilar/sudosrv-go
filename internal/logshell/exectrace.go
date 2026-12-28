// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace.go
package logshell

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Exec tracing: one record per execve inside the recorded session's process
// tree, obtained with ptrace.
//
// WHY PTRACE AND NOT THE SHELL. logsh relays a byte stream; it has no idea what
// the shell executed. The cheap alternative is a shell hook (bash's DEBUG trap,
// zsh's preexec) reporting each command as typed, but that only sees what is
// typed at a prompt, misses everything a script runs, and any user can switch it
// off with `trap - DEBUG`. Tracing execve catches commands from scripts, from
// subshells and from inside vim, and is shell-agnostic, so dash and fish are
// covered for free.
//
// IT IS BEST-EFFORT. The session user can get commands past it: clone with
// CLONE_UNTRACED, a background job that outlives the shell, a setuid program
// (see exectrace_setuid.go), or killing logsh. Kernel audit (auditd execve
// rules) is the control a session cannot switch off.
//
// WHAT IT COSTS, stated plainly because operators will hit all of these:
//
//   - Every exec stops the process until logsh resumes it. Unmeasurable in an
//     interactive session; noticeable in a build that spawns 100k processes.
//   - For a user other than root, shells and newly forked processes are also
//     stopped at every system call (see exectrace_setuid.go).
//   - A process can have only ONE tracer, so strace and gdb DO NOT WORK inside a
//     traced session. For an admin shell that is a real loss.
//   - Yama ptrace_scope of 2 or 3 blocks it outright. logsh runs unprivileged, so
//     there is no way around that; it warns and carries on with session recording
//     intact rather than refusing the login.
//
// It records executions, not commands as typed: a pipeline is three records, and
// `ls` is one record for /usr/bin/ls.

// ptrace requests and event codes that Go's syscall package does not export.
const (
	ptraceSeize     = 0x4206
	ptraceInterrupt = 0x4207
	ptraceListen    = 0x4208

	ptraceEventFork      = 1
	ptraceEventVfork     = 2
	ptraceEventClone     = 3
	ptraceEventExec      = 4
	ptraceEventVforkDone = 5
	ptraceEventExit      = 6
	// ptraceEventStop only ever arrives for a SEIZEd tracee. It is what makes
	// group-stop distinguishable from an ordinary signal-delivery-stop, which
	// under classic PTRACE_ATTACH it is not -- ptrace(2) calls that situation "a
	// mess" and recommends SEIZE for exactly this reason.
	ptraceEventStop = 128
)

// The looks for processes started by one that was let go end after quietLooks
// in a row show nothing new, or once attachDeadline has passed: the traced
// session stands still meanwhile.
const (
	quietLooks     = 2
	attachDeadline = time.Second
)

// waitAll matches Wait4 against every child, threads included.
const waitAll = 0x40000000 // __WALL

// ExecEvent is one observed execve.
type ExecEvent struct {
	PID  int
	Exe  string   // resolved binary, from /proc/<pid>/exe
	Argv []string // from /proc/<pid>/cmdline

	// Unfollowed is set when the tracer does not follow the process from here
	// on, and says so. On the record written as a process is let go for a
	// set-id program it names that program, which is not known to have run.
	Unfollowed string
	// Unprivileged is set when a setuid program was executed without its
	// privilege, and says which privilege it lost and why.
	Unprivileged string
	// Failed is set when the exec a process was let go for is seen to have
	// failed and the process is traced again, and says what it was.
	Failed string
	// Cut is set when Argv does not hold the whole argument vector, and says
	// what is missing.
	Cut string
	// Instead is set when a process let go for a privileged program, which it
	// names, is seen running another one without any new privilege.
	Instead string
	// Unsure is set when only the path of a program was read, and that could
	// be changed.
	Unsure string
	// Missed is set when commands may have been run without being logged, and
	// says which.
	Missed string
	// Summary is set on the last record of a session in which anything was
	// let go, which holds nothing else.
	Summary string
}

func ptraceRaw(req, pid int, addr, data uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE,
		uintptr(req), uintptr(pid), addr, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// isStopSignal reports the four signals that produce a group-stop.
func isStopSignal(s syscall.Signal) bool {
	switch s {
	case syscall.SIGSTOP, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU:
		return true
	}
	return false
}

// readExecEvent reads the new process image while the tracee is stopped at its
// exec. Stopped is the only safe moment: a microsecond later the process may
// have rewritten its own argv.
func readExecEvent(pid int) ExecEvent {
	ev := ExecEvent{PID: pid}
	base := "/proc/" + strconv.Itoa(pid)

	if raw, err := os.ReadFile(base + "/cmdline"); err == nil {
		for arg := range bytes.SplitSeq(raw, []byte{0}) {
			if len(arg) > 0 {
				ev.Argv = append(ev.Argv, string(arg))
			}
		}
	}
	// Not every process can be looked at: without CAP_SYS_PTRACE root is refused
	// one that took another group by executing a setgid program, or that may not
	// read the file it runs. The record then has only the arguments, which the
	// caller chose, and says so.
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		ev.Exe = exe
	} else {
		ev.Unsure = unlooked
	}
	return ev
}

// unlooked marks the record of a program whose file the tracer could not see.
const unlooked = "the file that ran could not be looked at: CMD is what its caller named it, which need not be that file"

// tracedChild is a child process running under exec tracing.
type tracedChild struct {
	outcome chan Outcome
}

// Wait blocks until the top-level process has exited.
func (t *tracedChild) Wait() Outcome { return <-t.outcome }

// startTraced starts cmd under ptrace and begins the wait loop.
//
// The entire child lifecycle -- fork, exec, and every subsequent ptrace and
// wait4 call -- happens on ONE locked OS thread. The kernel requires ptrace
// operations to come from the thread that attached, and a Go goroutine migrates
// between threads freely, so without LockOSThread the loop fails with ESRCH the
// first time the scheduler moves it.
//
// setid is command_log_setid: with SetIDDeny nothing is ever let go.
func startTraced(cmd *exec.Cmd, setid string, onExec func(ExecEvent), hooks ...childStartHooks) (*tracedChild, error) {
	started := make(chan error, 1)
	tc := &tracedChild{outcome: make(chan Outcome, 1)}

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		// Ptrace makes the child PTRACE_TRACEME before exec, so it stops at the
		// shell's own execve. That stop is the synchronisation point: it
		// guarantees we are attached before the shell has run anything at all,
		// including its rc files. Seizing after a plain Start would leave a
		// window -- small, but a hostile .bashrc lives exactly there.
		cmd.SysProcAttr.Ptrace = true

		// A process whose parent has gone then stays a descendant of this one:
		// one started while its parent was let go for a privileged program can
		// still be found, and still be traced under Yama's ptrace_scope 1,
		// which allows no other. The wait loop reaps it.
		if os.Geteuid() != 0 {
			if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
				Alertf(syslogWarning, "command log: cannot adopt orphaned processes, some may not be traced again after a failed privileged exec: %v", err)
			}
		}

		if err := startWithInheritedLimit(cmd); err != nil {
			started <- err
			return
		}
		for _, hook := range hooks {
			if hook.started != nil {
				hook.started(cmd)
			}
		}
		pid := cmd.Process.Pid

		if err := upgradeToSeize(pid); err != nil {
			// Nothing has been recorded yet and the shell is still stopped;
			// killing it is the only honest outcome, since the caller asked for
			// a traced session and cannot be given one.
			_ = cmd.Process.Kill()
			_, _ = syscall.Wait4(pid, nil, 0, nil)
			started <- err
			return
		}
		started <- nil

		tc.outcome <- traceLoop(pid, setid == SetIDDeny, onExec, func() {
			for _, hook := range hooks {
				if hook.exiting != nil {
					hook.exiting(cmd)
				}
			}
		})
	}()

	if err := <-started; err != nil {
		return nil, err
	}
	return tc, nil
}

// traceOptions are what every tracee is seized with. TRACESYSGOOD marks a
// system-call stop apart from a real SIGTRAP.
const traceOptions = uintptr(syscall.PTRACE_O_TRACESYSGOOD |
	syscall.PTRACE_O_TRACEEXEC |
	syscall.PTRACE_O_TRACEFORK |
	syscall.PTRACE_O_TRACEVFORK |
	syscall.PTRACE_O_TRACECLONE |
	syscall.PTRACE_O_TRACEEXIT)

// upgradeToSeize converts the initial PTRACE_TRACEME attachment into a SEIZE
// attachment, which is the only one with usable group-stop semantics.
//
// The dance is: consume the exec stop, detach while delivering SIGSTOP so the
// process stays put, confirm it stopped, seize it, then let it go. Every step
// happens with the process stopped, so there is no window for it to run
// untraced.
func upgradeToSeize(pid int) error {
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return fmt.Errorf("waiting for the initial trace stop: %w", err)
	}
	if !ws.Stopped() {
		return fmt.Errorf("the shell did not stop for tracing (status %v)", ws)
	}

	// Detach, delivering SIGSTOP: the process leaves ptrace-stop and immediately
	// enters group-stop instead of running.
	if err := ptraceRaw(syscall.PTRACE_DETACH, pid, 0, uintptr(syscall.SIGSTOP)); err != nil {
		return fmt.Errorf("detaching before seize: %w", err)
	}
	// WUNTRACED because we are now its plain parent, not its tracer.
	if _, err := syscall.Wait4(pid, &ws, syscall.WUNTRACED, nil); err != nil {
		return fmt.Errorf("waiting for the stop before seize: %w", err)
	}

	if err := ptraceRaw(ptraceSeize, pid, 0, traceOptions); err != nil {
		// The usual cause is Yama ptrace_scope >= 2, which logsh cannot work
		// around because it runs unprivileged.
		return fmt.Errorf("PTRACE_SEIZE failed (kernel.yama.ptrace_scope may be 2 or 3): %w", err)
	}
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		return fmt.Errorf("resuming the shell after seize: %w", err)
	}
	return nil
}

// traceLoop is the tracer. It returns once the top-level process has exited.
// With deny set it lets go of nothing.
func traceLoop(top int, deny bool, onExec func(ExecEvent), beforeExit ...func()) Outcome {
	tracked := map[int]bool{top: true}
	var outcome Outcome
	// A privileged tracer does not cost a setuid program anything, so it has
	// no reason to stop at system calls, and nor has one that lets go of
	// nothing.
	unprivileged := os.Geteuid() != 0
	release := unprivileged && !deny
	// free holds the processes resumed to their next event rather than their
	// next system call. A process not listed is stopped at system calls.
	free := map[int]bool{}
	resume := func(pid int, sig uintptr) {
		request := syscall.PTRACE_SYSCALL
		if !release || free[pid] {
			request = syscall.PTRACE_CONT
		}
		_ = ptraceRaw(request, pid, 0, sig)
	}

	// released holds the processes let go of for a privileged exec, by process
	// id, until it is known what became of it; retaken the threads that have
	// been seized again and still wait for a SIGCONT.
	released := map[int]*releasedExec{}
	retaken := map[int]bool{}
	// suspended holds, for a process started by vfork, the thread that waits
	// for it.
	suspended := map[int]int{}
	// lost holds the processes recorded as impossible to trace.
	lost := map[int]bool{}
	// letGo counts the processes let go of, and back those traced again.
	var letGo, back int
	defer func() {
		if letGo > 0 {
			onExec(ExecEvent{Summary: fmt.Sprintf("processes let go for a set-id program: %d, "+
				"of which traced again: %d. Commands may be missing from this log", letGo, back)})
		}
	}()
	// take attaches to the threads of a process that nobody traces.
	take := func(pid int, exe string) (seized bool) {
		tasks, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
		if err != nil {
			return false // gone
		}
		for _, task := range tasks {
			tid, err := strconv.Atoi(task.Name())
			if err != nil || reseize(tid) != nil {
				continue
			}
			seized = true
			tracked[tid] = true
			free[tid] = exe != "" && !isLauncher(exe)
			_ = ptraceRaw(ptraceInterrupt, tid, 0, 0)
		}
		return seized
	}
	// attach takes up the processes a released one started, which were never
	// traced. Each is recorded as it is found. It looks again for as long as a
	// look shows something new, since a process found, or one already over,
	// can have started another.
	attach := func(r *releasedExec) {
		ended := map[int]bool{}
		deadline := time.Now().Add(attachDeadline)
		for quiet := 0; quiet < quietLooks; {
			found, over := r.untraced(released)
			news := false
			for _, pid := range found {
				ev := readExecEvent(pid)
				ev.Missed = foundUntraced
				if take(pid, ev.Exe) {
					news = true
					onExec(ev)
					continue
				}
				switch state := procStatus(pid, "State"); {
				case state == "" || strings.HasPrefix(state, "Z"):
					over = append(over, pid)
				case !lost[pid] && ownCredentials(pid):
					lost[pid] = true
					ev.Missed = cannotBeTraced
					onExec(ev)
				}
			}
			for _, pid := range over {
				news = news || !ended[pid]
				ended[pid] = true
			}
			if !news {
				quiet++
			} else if quiet = 0; time.Now().After(deadline) {
				onExec(ExecEvent{PID: r.pid, Missed: stillUnfollowed})
				break
			}
			time.Sleep(releasePollInterval)
		}
		if len(ended) > 0 {
			onExec(ExecEvent{PID: r.pid, Missed: endedUntraced})
		}
	}
	// report records what became of a release, and attaches again where no
	// privileged program runs. It reports whether the process is traced again.
	// Where a privileged one runs, or nothing shows what does, there is nothing
	// to add to the record written when the process was let go.
	report := func(r *releasedExec, result execResult) (traced bool) {
		// Another thread's exec ended the one that was let go, or it returned.
		// The process has been followed by its other threads all along.
		if result == execEnded {
			back++
			r.resume()
			attach(r)
			return true
		}
		if result != execFailed && result != execOther {
			r.resume()
			// What was not seen may have started processes and gone.
			if result == execUnknown && r.pid != top {
				attach(r)
			}
			return false
		}
		// Read before seizing, which changes it.
		stopped := r.held && strings.HasPrefix(procStatus(r.tid, "State"), "T")
		whole := r.heldThrough()
		ev := r.failed()
		if result == execOther {
			ev = r.instead()
		}
		if !whole {
			ev.Missed = missedBeforeReattach
		}
		if err := reseize(r.tid); err != nil {
			// One that has ended since is not there to be traced, and nothing
			// is left to say of it.
			if state := procStatus(r.tid, "State"); state == "" || strings.HasPrefix(state, "Z") {
				r.resume()
				if result == execOther {
					onExec(ev)
				}
				// Another thread's exec can have ended this one since it was
				// looked at.
				if tracedThreadOf(r.pid) {
					back++
					attach(r)
					return true
				}
				return false
			}
			Alertf(syslogWarning, "command log: process %d was let go for a %s program, did not get its privilege and cannot be traced again: %v",
				r.pid, r.privilege, err)
			r.resume()
			// What it was seen to run is still worth its line.
			if result == execOther {
				onExec(ev)
			}
			onExec(r.untraceable())
			return false
		}
		back++
		if r.held && !stopped {
			// Its stop may still be on the way, and would then be taken for one
			// of the session's and left in force. SIGCONT discards it.
			r.resume()
		}
		tracked[r.tid] = true
		delete(free, r.tid)
		if result == execOther && ev.Exe != "" && !isLauncher(ev.Exe) {
			free[r.tid] = true
		}
		if stopped {
			retaken[r.tid] = true // continued once its stop is seen
		} else {
			_ = ptraceRaw(ptraceInterrupt, r.tid, 0, 0)
		}
		Alertf(syslogWarning, "command log: the exec of a %s program (%s) by process %d did not give it that program's privilege; tracing resumed",
			r.privilege, r.target, r.pid)
		onExec(ev)
		attach(r)
		return true
	}
	// abandon reports what is still unsettled when the tracer stops, and
	// leaves nothing stopped on its account.
	abandon := func() {
		for tid := range retaken {
			_ = unix.Kill(tid, syscall.SIGCONT)
		}
		for pid, r := range released {
			delete(released, pid)
			onExec(r.abandoned())
		}
	}

	for {
		for pid, r := range released {
			result := r.result()
			if result == execPending {
				continue
			}
			delete(released, pid)
			if !report(r, result) && pid == top {
				// The session's own process is no longer traced, so there is
				// nothing left to drive this loop.
				abandon()
				detachTracees(tracked, top)
				return waitReleased(top, beforeExit...)
			}
		}

		// A released process is not reported by wait, so it is polled. While
		// the session's own process is one, waiting for any child could reap it
		// before beforeExit has run, so each tracee is waited for by name.
		var ws syscall.WaitStatus
		var pid int
		var err error
		switch {
		case released[top] != nil:
			pid, err = waitListed(tracked, &ws)
		case len(released) > 0:
			pid, err = syscall.Wait4(-1, &ws, waitAll|syscall.WNOHANG, nil)
		default:
			pid, err = syscall.Wait4(-1, &ws, waitAll, nil)
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if pid == 0 && err == nil {
			time.Sleep(releasePollInterval)
			continue
		}
		if err != nil || pid <= 0 {
			// ECHILD: everything is gone.
			break
		}

		if ws.Exited() || ws.Signaled() {
			delete(tracked, pid)
			delete(free, pid)
			delete(retaken, pid)
			if pid == top {
				outcome = outcomeFromStatus(ws)
				break
			}
			continue
		}
		if !ws.Stopped() {
			continue
		}
		tracked[pid] = true

		sig := ws.StopSignal()
		switch event := int(ws) >> 16; event {
		case ptraceEventExec:
			// An exec by a traced thread ends the other threads of its process,
			// a released one among them.
			if r := released[pid]; r != nil {
				delete(released, pid)
				back++
				attach(r)
			}
			ev := readExecEvent(pid)
			if unprivileged {
				// Too late to release this one: either the process was not
				// stopped before the exec, or the program is not one that is
				// let go for, or nothing is.
				if privilege, _ := grantedBy("/proc/" + strconv.Itoa(pid) + "/exe"); privilege != "" {
					ev.Unprivileged = privilege + " program: executed while traced"
				}
			}
			free[pid] = !isLauncher(ev.Exe)
			onExec(ev)
			resume(pid, 0)

		case ptraceEventFork, ptraceEventVfork, ptraceEventClone:
			// Track the new tracee immediately, even if the shell exits before
			// its initial stop has been consumed by this loop.
			if child, err := syscall.PtraceGetEventMsg(pid); err == nil {
				tracked[int(child)] = true
				if event == ptraceEventVfork {
					suspended[int(child)] = pid
				}
				// A thread runs the same program as its creator. A new
				// process is stopped at system calls until it execs.
				if event == ptraceEventClone && free[pid] && processID(pid) == processID(int(child)) {
					free[int(child)] = true
				} else {
					delete(free, int(child))
				}
			}
			resume(pid, 0)

		case ptraceEventVforkDone:
			for child, parent := range suspended {
				if parent == pid {
					delete(suspended, child)
				}
			}
			resume(pid, 0)

		case ptraceEventExit:
			// While the session's process is released, the first thread of it
			// ends when another one execs, and the process does not.
			if pid == top && released[top] != nil {
				// Its pid is about to belong to the released thread.
				resume(pid, 0)
				delete(tracked, pid)
				continue
			}
			if pid == top {
				for _, fn := range beforeExit {
					fn()
				}
			}
			resume(pid, 0)

		case ptraceEventStop:
			// Either a group-stop or a newly attached tracee reporting in.
			// A group-stop must be LEFT stopped -- resuming it here is what
			// silently breaks ^Z inside a recorded session.
			if retaken[pid] {
				// Stopped by the tracer, not by the session.
				delete(retaken, pid)
				_ = unix.Kill(pid, syscall.SIGCONT)
				resume(pid, 0)
			} else if isStopSignal(sig) {
				if err := ptraceRaw(ptraceListen, pid, 0, 0); err != nil {
					resume(pid, 0)
				}
			} else {
				resume(pid, 0)
			}

		default:
			if sig == syscall.SIGTRAP|0x80 {
				r, err := privilegedExec(pid, suspended[pid])
				if errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EINVAL) {
					// The kernel cannot say which system call this is.
					release = false
					Alertf(syslogWarning, "command log: this kernel cannot stop before a setuid program, "+
						"which will run without its privilege: %v", err)
				}
				switch {
				case r == nil:
				case released[r.pid] != nil:
					// One thread of a process is let go at a time: what became
					// of its exec could not be told from another's.
					onExec(r.kept())
				default:
					// Written first, so that it is there whatever happens to
					// logsh once the process is let go.
					onExec(r.letGo(r.pid == top))
					if r.release(r.pid == top) {
						letGo++
						delete(tracked, pid)
						delete(free, pid)
						released[r.pid] = r
						continue
					}
				}
				resume(pid, 0)
				continue
			}
			// Signal-delivery-stop: pass the signal through, or the traced
			// session would swallow every SIGINT the user sends.
			inject := uintptr(sig)
			if sig == syscall.SIGTRAP {
				inject = 0
			}
			resume(pid, inject)
		}
	}

	abandon()
	detachTracees(tracked, top)
	return outcome
}

// waitListed is wait4 without blocking over the named tracees only. It returns
// 0 when none of them has anything to report.
func waitListed(tracked map[int]bool, ws *syscall.WaitStatus) (int, error) {
	for tid := range tracked {
		pid, err := syscall.Wait4(tid, ws, waitAll|syscall.WNOHANG, nil)
		switch {
		case pid > 0:
			return pid, nil
		case errors.Is(err, syscall.ECHILD):
			delete(tracked, tid) // gone
		}
	}
	return 0, nil
}

// waitReleased waits for the session's process once it is no longer traced,
// running beforeExit while it is still an unreaped zombie as traceLoop does.
func waitReleased(pid int, beforeExit ...func()) Outcome {
	for deadline := time.Now().Add(detachDeadline); releaseThreads(pid) && time.Now().Before(deadline); {
		time.Sleep(detachPollInterval)
	}
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, syscall.EINTR) {
			if err == nil {
				for _, fn := range beforeExit {
					fn()
				}
			}
			break
		}
	}
	var ws syscall.WaitStatus
	for {
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err == nil {
			return outcomeFromStatus(ws)
		}
		if !errors.Is(err, syscall.EINTR) {
			return Outcome{ExitCode: 1}
		}
	}
}

// releaseThreads lets go of the threads of process pid that are still traced and
// have stopped, and reports whether any traced one is left.
//
// An exec ends the other threads of a process and waits for each that is still
// traced: one stopped on its way out, or dead and not collected. detachTracees
// leaves such behind. It skips the process's first thread, and does not know a
// thread created since the last stop was read.
func releaseThreads(pid int) (left bool) {
	tasks, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
	if err != nil {
		return false
	}
	for _, task := range tasks {
		tid, err := strconv.Atoi(task.Name())
		if err != nil {
			continue
		}
		if tracer := procStatus(tid, "TracerPid"); tracer == "" || tracer == "0" {
			continue // gone, or not traced
		}
		// Waiting for the first thread could collect the process itself, which
		// is for waitReleased to do. So only its stops are taken here.
		if tid == pid {
			if strings.HasPrefix(procStatus(tid, "State"), "Z") {
				continue
			}
			var info unix.Siginfo
			err := unix.Waitid(unix.P_PID, pid, &info, unix.WSTOPPED|unix.WNOHANG|unix.WNOWAIT, nil)
			if err != nil || info.Signo == 0 {
				left = true
				_ = ptraceRaw(ptraceInterrupt, tid, 0, 0)
				continue
			}
		}
		left = true
		var ws syscall.WaitStatus
		switch got, err := syscall.Wait4(tid, &ws, waitAll|syscall.WNOHANG, nil); {
		case err == nil && got == tid && ws.Stopped():
			_ = ptraceRaw(syscall.PTRACE_DETACH, tid, 0, detachSignal(ws))
		case err == nil && got == 0:
			// Still running, as after an exec that failed: stop it.
			_ = ptraceRaw(ptraceInterrupt, tid, 0, 0)
		}
	}
	return left
}

// procStatus is one field of /proc/<tid>/status, or "" when it cannot be read.
func procStatus(tid int, field string) string {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/status")
	if err != nil {
		return ""
	}
	_, rest, _ := strings.Cut(string(raw), "\n"+field+":")
	value, _, _ := strings.Cut(rest, "\n")
	return strings.TrimSpace(value)
}

// processID is the id of the process thread tid belongs to, or tid itself when
// that cannot be read.
func processID(tid int) int {
	if pid, err := strconv.Atoi(procStatus(tid, "Tgid")); err == nil {
		return pid
	}
	return tid
}

// detachDeadline bounds how long the tracer spends releasing tracees after the
// session ends. A tracee that never reaches a ptrace stop (uninterruptible I/O
// on a hung mount, say) must not be able to hold up logsh, and with it the SSH
// connection and the recording.
const detachDeadline = 2 * time.Second

// detachPollInterval is the pause between collection rounds when no tracee
// reported a stop.
const detachPollInterval = 5 * time.Millisecond

// detachSignal returns the signal to hand to PTRACE_DETACH for a tracee that
// stopped with ws. A signal-delivery-stop must re-inject its signal: detaching
// with 0 would suppress it, so a job the kernel just sent SIGHUP (the shell's
// exit hangs up the foreground group) would keep running. Every event stop --
// PTRACE_EVENT_STOP from our interrupt or a group-stop, exec/fork/exit and
// friends, a new tracee's initial stop -- carries no signal worth delivering.
func detachSignal(ws syscall.WaitStatus) uintptr {
	if int(ws)>>16 != 0 {
		return 0
	}
	sig := ws.StopSignal()
	if sig == syscall.SIGTRAP || sig == syscall.SIGTRAP|0x80 {
		return 0
	}
	return uintptr(sig)
}

// detachTracees lets everything still alive run free. A backgrounded process
// must outlive the session rather than being frozen by a tracer that has gone
// away.
//
// PTRACE_DETACH requires a ptrace stop. Leaving a running task attached would
// strand it at a later exit event, including SIGKILL from the certificate
// expiry supervisor. So every tracee is interrupted first, then all of them are
// polled without blocking. Polling every one each round matters: a process
// inside vfork cannot reach its interrupt stop until its child, itself parked in
// an unconsumed exec stop, has been detached. Blocking on one pid at a time
// deadlocks on exactly that pair.
func detachTracees(tracked map[int]bool, top int) {
	pending := make(map[int]bool, len(tracked))
	for pid := range tracked {
		if pid == top {
			continue
		}
		pending[pid] = true
		// Errors are ignored: ESRCH means the task is gone or was never ours.
		_ = ptraceRaw(ptraceInterrupt, pid, 0, 0)
	}

	deadline := time.Now().Add(detachDeadline)
	for len(pending) > 0 && time.Now().Before(deadline) {
		progressed := false
		for pid := range pending {
			var ws syscall.WaitStatus
			wpid, err := syscall.Wait4(pid, &ws, waitAll|syscall.WNOHANG, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				delete(pending, pid) // ECHILD or similar: not ours to detach.
				progressed = true
				continue
			}
			if wpid == 0 {
				continue // no status change yet
			}
			progressed = true
			if !ws.Stopped() {
				delete(pending, pid) // exited or was killed
				continue
			}
			switch int(ws) >> 16 {
			case ptraceEventFork, ptraceEventVfork, ptraceEventClone:
				// The new child is auto-attached and must be detached too. Read
				// it before detaching the parent. It starts with a stop already
				// pending, so it needs no interrupt of its own.
				if child, err := syscall.PtraceGetEventMsg(pid); err == nil && !pending[int(child)] {
					pending[int(child)] = true
				}
			}
			_ = ptraceRaw(syscall.PTRACE_DETACH, pid, 0, detachSignal(ws))
			delete(pending, pid)
		}
		if !progressed {
			time.Sleep(detachPollInterval)
		}
	}
	// Anything left is deliberately not waited for. logsh is about to exit and
	// no PTRACE_O_EXITKILL is set, so the kernel detaches the remaining tracees
	// itself.
}

// outcomeFromStatus translates a raw wait status, matching waitOutcome's
// conventions so a traced and an untraced session report identically.
func outcomeFromStatus(ws syscall.WaitStatus) Outcome {
	if ws.Signaled() {
		sig := ws.Signal()
		return Outcome{
			ExitCode:   128 + int(sig),
			Signal:     signalName(sig),
			CoreDumped: ws.CoreDump(),
		}
	}
	return Outcome{ExitCode: ws.ExitStatus()}
}
