// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_release.go
package logshell

import (
	"cmp"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RELEASING A PROCESS, AND TAKING IT BACK. A process about to execute a
// privileged program is let go before the exec (see exectrace_setuid.go). The
// exec can still fail, with an oversized environment for one, or the kernel can
// run something else than the tracer saw. So the tracer watches what becomes of
// the exec, and says no more than it sees:
//
//   - credentials that changed: a privileged program runs;
//   - the same program image as before: the exec failed;
//   - another image, with the credentials it had: that is what runs, and it is
//     recorded and traced;
//   - anything else: what ran is not known, and the record says so.
//
// A privileged program that runs cannot be looked at, so it is named from the
// path as it was before. Where that path could be changed in between, the record
// says that what ran may be another.
//
// In the two middle cases the tracer attaches again, to the process and to any
// it started meanwhile.
//
// Where nobody else can notice, a SIGSTOP is queued before letting go. It takes
// effect when execve returns, however it returns, so the process runs nothing
// before it is traced again. A parent that waits for stopped children, as a
// shell with job control does, would see it, so a process in a process group
// apart from its parent's is watched without being stopped. And any process of
// the user can discard the stop with SIGCONT. Unless the process is found still
// stopped on its way out of execve, the record says that commands may be
// missing.

const (
	// releaseDeadline bounds the wait to learn what became of an exec.
	releaseDeadline = 2 * time.Second
	// releasePollInterval is how often a released process is looked at.
	releasePollInterval = 200 * time.Microsecond
)

// reseize attaches again to a thread that is not traced. Tests replace it to
// stand in for a kernel that refuses.
var reseize = func(tid int) error { return ptraceRaw(ptraceSeize, tid, 0, traceOptions) }

// releaseDecided and releaseDetached are seams through which tests change what
// a process is about to execute once the tracer has decided to let go of it,
// and keep the tracer from looking at one it has just let go of.
var releaseDecided, releaseDetached = func() {}, func() {}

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
	before    image  // what it ran before
	creds     string // its credentials before
	abi       execABI
	doubt     bool      // the path could name another program to the kernel
	held      bool      // a SIGSTOP waits for it at the end of the execve
	reaped    string    // what its ended children had done, before
	since     uint64    // when it was let go, in the units of a start time
	changed   time.Time // when another image was first seen in it
	deadline  time.Time
}

// image tells one program image from another, a second run of the same file
// included: the kernel hands every exec 16 fresh random bytes.
type image struct {
	dev, ino uint64
	random   [16]byte
	readable bool // random was read
}

// atRandom is AT_RANDOM, the auxiliary vector entry that points at them.
const atRandom = 25

// imageOf reads the image of thread tid, whose pointers are of word bytes.
func imageOf(tid, word int) (image, error) {
	var img image
	proc := "/proc/" + strconv.Itoa(tid)
	var st unix.Stat_t
	if err := unix.Stat(proc+"/exe", &st); err != nil {
		return img, err
	}
	img.dev, img.ino = uint64(st.Dev), st.Ino // #nosec G115 -- only compared
	auxv, err := os.ReadFile(proc + "/auxv")
	if err != nil {
		return img, err
	}
	value := func(b []byte) uint64 {
		if word == 4 {
			return uint64(binary.NativeEndian.Uint32(b))
		}
		return binary.NativeEndian.Uint64(b)
	}
	for at := 0; at+2*word <= len(auxv); at += 2 * word {
		if value(auxv[at:]) != atRandom {
			continue
		}
		mem, err := os.Open(proc + "/mem")
		if err != nil {
			return img, err
		}
		_, err = mem.ReadAt(img.random[:], int64(value(auxv[at+word:]))) // #nosec G115 -- a user address
		img.readable = err == nil
		return img, errors.Join(err, mem.Close())
	}
	return img, errors.New("no AT_RANDOM")
}

// imageUnchanged reports whether the image the thread had is the one it has.
func (r *releasedExec) imageUnchanged() (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/"+strconv.Itoa(r.tid)+"/exe", &st); err != nil {
		return false, err
	}
	if uint64(st.Dev) != r.before.dev || st.Ino != r.before.ino { // #nosec G115 -- only compared
		return false, nil
	}
	now, err := imageOf(r.tid, r.abi.word)
	if err != nil {
		return false, err
	}
	if !r.before.readable {
		return false, errors.New("the image before the exec could not be read")
	}
	return now.random == r.before.random, nil
}

type execResult int

const (
	execPending execResult = iota
	execRan                // a privileged program runs
	execFailed             // the old program is still there
	execOther              // another one runs, without any new privilege
	execUnknown
)

// imageSettle is how long a new image is looked at, while the process runs, for
// a change of credentials that the kernel makes just after the image.
const imageSettle = 50 * time.Millisecond

// releaseSetuidExec detaches the tracee if it is stopped on entry to an execve
// of a program that would gain privilege. top is the session's own process.
func releaseSetuidExec(tid, top int) (*releasedExec, error) {
	entry, err := getSyscallEntry(tid)
	if err != nil || entry.op != syscallInfoEntry {
		return nil, err
	}
	abi := abiOf(entry.arch)
	path, argv, changeable, ok := execPath(tid, abi, entry)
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
		ev: ExecEvent{PID: pid}, reaped: reapedWork(pid),
		// Another thread can rewrite the path in memory before it is read again.
		doubt: changeable || procStatus(pid, "Threads") != "1"}
	r.ev.Argv, r.ev.Cut = peekArgv(tid, argv, abi.word)
	if exe, err := filepath.EvalSymlinks(path); err == nil {
		r.ev.Exe, r.target = exe, exe
	}
	// Unreadable is fine: what became of the exec is then known only if the
	// credentials tell.
	r.before, _ = imageOf(tid, abi.word)
	r.since = bootTicks()
	r.held = (pid == top || sharesParentsGroup(pid)) && unix.Tgkill(pid, tid, syscall.SIGSTOP) == nil
	releaseDecided()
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

// bootTicks is now as /proc/<pid>/stat gives the start of a process: USER_HZ
// ticks, of which there are 100 a second, since boot.
func bootTicks() uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return uint64(ts.Nano() / 1e7) // #nosec G115 -- not negative
}

// inExec reports whether the thread is in a system call, and whether that call
// is an exec.
func (r *releasedExec) inExec() (in, exec bool) {
	nr, ok := currentSyscall(r.tid)
	return ok, ok && (nr == r.abi.execve || nr == r.abi.execveat)
}

// result says what has become of the exec so far.
func (r *releasedExec) result() execResult {
	now := credentials(r.pid)
	// A process that has ended keeps its credentials until it is reaped.
	if now != "//" && now != r.creds {
		return execRan
	}
	state := procStatus(r.tid, "State")
	if state == "" && r.tid != r.pid {
		// A thread that execs takes over the process id.
		r.tid = r.pid
		state = procStatus(r.tid, "State")
	}
	if now == "//" || state == "" || strings.HasPrefix(state, "Z") {
		return execUnknown // it ended before anything showed what it ran
	}
	same, err := r.imageUnchanged()
	in, exec := r.inExec()
	out := strings.HasPrefix(state, "T") || in && !exec
	if err == nil && !same && r.changed.IsZero() {
		r.changed = time.Now()
	}
	switch {
	case out:
	case time.Now().Before(r.deadline):
		if err != nil || same || exec || time.Since(r.changed) < imageSettle {
			return execPending
		}
	case exec:
		return execUnknown
	}
	switch {
	case err != nil:
		return execUnknown
	case same:
		return execFailed
	}
	return execOther
}

// heldThrough reports that the thread has run nothing since the exec returned:
// it is still stopped on the way out of it. A process that was continued, ran a
// command and was stopped again has children's work to show for it.
func (r *releasedExec) heldThrough() bool {
	if !r.held || !strings.HasPrefix(procStatus(r.tid, "State"), "T") || reapedWork(r.pid) != r.reaped {
		return false
	}
	_, exec := r.inExec()
	return exec
}

// statFields returns the fields of /proc/<pid>/stat from the state on. The name
// before them, in parentheses, can hold anything.
func statFields(pid int) []string {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil
	}
	f := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
	if len(f) < 20 {
		return nil
	}
	return f
}

// reapedWork is the page faults of the children a process has waited for.
func reapedWork(pid int) string {
	f := statFields(pid)
	if f == nil {
		return ""
	}
	return f[8] + "/" + f[10]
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
	ev := r.event(result, top)
	switch result {
	case execFailed:
		ev = r.event(execUnknown, top)
	case execOther:
		ev = r.instead()
		ev.Unfollowed = "the tracer stopped before it could attach again"
	}
	r.resume()
	return ev
}

// instead is the record of what a released process runs in place of the program
// it was let go for, or of that program where it got no privilege.
func (r *releasedExec) instead() ExecEvent {
	ev := readExecEvent(r.tid)
	ev.PID = r.pid
	if ev.Exe == r.target {
		ev.Unprivileged = r.privilege
	} else {
		ev.Instead = r.privilege + " program " + r.target
	}
	return ev
}

// The notes of commands that may not have been logged.
const (
	missedBeforeReattach = "what it ran before it was traced again may not be logged"
	foundUntraced        = "started while its parent was not traced; what it ran before may not be logged"
	cannotBeTraced       = "started while its parent was not traced and cannot be traced; neither it nor what it starts is logged"
)

// untraced returns the processes that nobody traces and that the released one
// may have started: those descended from it, and those started since the release
// that are descended from the tracer, where one whose parent has gone ends up
// (see startTraced). A process still being released, and its descendants, are
// left as they are: attaching would take their privilege.
func (r *releasedExec) untraced(released map[int]*releasedExec) []int {
	type proc struct {
		parent  int
		started uint64
	}
	all := map[int]proc{}
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		f := statFields(pid)
		if f == nil {
			continue
		}
		parent, _ := strconv.Atoi(f[1])
		started, _ := strconv.ParseUint(f[19], 10, 64)
		all[pid] = proc{parent, started}
	}
	under := func(pid, ancestor int) bool {
		for range len(all) {
			p, ok := all[pid]
			if !ok {
				return false
			}
			if pid = p.parent; pid == ancestor {
				return true
			}
		}
		return false
	}
	var found []int
	for pid, p := range all {
		self := os.Getpid()
		if pid == r.pid || pid == self {
			continue
		}
		if !under(pid, r.pid) && (p.started < r.since || !under(pid, self)) {
			continue
		}
		releasing := false
		for other := range released {
			releasing = releasing || pid == other || under(pid, other)
		}
		// A zombie has nothing left to trace; it is in the map for those
		// below it.
		if !releasing && procStatus(pid, "TracerPid") == "0" && !strings.HasPrefix(procStatus(pid, "State"), "Z") {
			found = append(found, pid)
		}
	}
	// Oldest first, so that the record reads in order.
	slices.SortFunc(found, func(a, b int) int {
		return cmp.Or(cmp.Compare(all[a].started, all[b].started), cmp.Compare(a, b))
	})
	return found
}

// ownCredentials reports whether a process has this one's user and group, as one
// that could be traced has. A process of a privileged program that ran has not.
func ownCredentials(pid int) bool {
	all := func(line string, id int) bool {
		f := strings.Fields(procStatus(pid, line))
		return len(f) == 4 && !slices.ContainsFunc(f, func(s string) bool { return s != strconv.Itoa(id) })
	}
	return all("Uid", os.Getuid()) && all("Gid", os.Getgid())
}

// unsure marks the record of a program that was never seen, only its path.
const unsure = "named from the path as it was before the exec, which could be changed: what ran may be another program"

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
		if r.doubt {
			ev.Unsure = unsure
		}
		ev.Unfollowed = r.privilege + " program; whether it ran is not known and the process is not traced again" + ends
	default:
		if r.doubt {
			ev.Unsure = unsure
		}
		ev.Unfollowed = r.privilege + " program"
		if top {
			ev.Unfollowed += "; it replaced the session's shell, so the command log ends here"
		}
	}
	return ev
}
