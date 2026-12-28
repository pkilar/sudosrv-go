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
// run something else than the tracer saw. The record written as the process is
// let go therefore says only that, and the tracer adds to it no more than it
// sees:
//
//   - the privilege that the file grants: a privileged program runs, and there
//     is nothing to add;
//   - the same program image as before: the exec failed;
//   - another image, without that privilege: that is what runs, and it is
//     recorded and traced;
//   - anything else: what ran is not known, and nothing is added.
//
// Only the privilege of that file counts. Other changes of credentials, a new
// user namespace for one, are the process's own doing.
//
// Where the path of the file could be changed between the look at it and the
// exec, the record says so.
//
// In the two middle cases the tracer attaches again, to the process and to any
// it started meanwhile. That is best effort: the recorded user can outrun it,
// and command_log_setid: deny is the setting under which nothing is let go.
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
	grant     grant  // what that program's file would give it
	before    image  // what it ran before
	abi       execABI
	doubt     bool      // the path could name another program to the kernel
	held      bool      // a SIGSTOP waits for it at the end of the execve
	reaped    string    // what its ended children had done, before
	since     uint64    // when it was let go, in the units of a start time
	changed   time.Time // when another image was first seen in it
	deadline  time.Time
	// judged is when a verdict was first reached on a thread of a process that
	// has others.
	judged time.Time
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
		// The error is of an image the kernel is still building, or one that
		// may not be looked at.
		_, err := imageOf(r.tid, r.abi.word)
		return false, err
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
	execRan                // a program with the file's privilege runs
	execFailed             // the old program is still there
	execOther              // another one runs, without any new privilege
	execUnknown
	execEnded // the thread is gone, and its process is still traced
)

// imageSettle is how long a new image is looked at, while the process runs, for
// the stop that holds it. One that nothing holds is not waited for: the kernel
// sets an exec's credentials before the random bytes of its image, so an image
// that can be read whole is final, and such a process may be over in no time.
const imageSettle = 50 * time.Millisecond

// privilegedExec describes the exec of a program that would gain privilege, if
// thread tid is stopped on entry to one, and returns nil otherwise. vforker is
// the thread waiting for tid in vfork, or 0.
func privilegedExec(tid, vforker int) (*releasedExec, error) {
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
	name := uintptr(entry.args[0])
	if entry.nr == abi.execveat {
		name = uintptr(entry.args[1])
	}
	// The process id, not the thread's: a thread that execs takes it over, and
	// it can only be asked for while the thread still has its own.
	pid := processID(tid)
	r := &releasedExec{tid: tid, pid: pid, privilege: privilege, abi: abi, target: path,
		ev: ExecEvent{PID: pid}, reaped: reapedWork(pid), grant: grantOf(path, pid),
		// Another thread or process can rewrite the path in memory before it is
		// read again.
		doubt: changeable || procStatus(pid, "Threads") != "1" || sharedWithOthers(tid, pid, vforker, name)}
	r.ev.Argv, r.ev.Cut = peekArgv(tid, argv, abi.word)
	if exe, err := filepath.EvalSymlinks(path); err == nil {
		r.ev.Exe, r.target = exe, exe
	}
	// Unreadable is fine: what became of the exec is then known only if the
	// privilege shows.
	r.before, _ = imageOf(tid, abi.word)
	return r, nil
}

// release lets go of the thread that is about to exec, and reports whether it
// did. top says that its process is the session's own.
func (r *releasedExec) release(top bool) bool {
	r.since = bootTicks()
	r.held = (top || sharesParentsGroup(r.pid)) && unix.Tgkill(r.pid, r.tid, syscall.SIGSTOP) == nil
	releaseDecided()
	if err := ptraceRaw(syscall.PTRACE_DETACH, r.tid, 0, 0); err != nil {
		return false // it is gone
	}
	releaseDetached()
	r.deadline = time.Now().Add(releaseDeadline)
	return true
}

// The kinds of resource kcmp(2) compares.
const (
	kcmpVM    = 1 // the address space
	kcmpFiles = 2 // the descriptor table
	kcmpFS    = 3 // the root and working directories
)

// kcmp reports whether threads a and b share a resource.
func kcmp(a, b, kind int) (bool, error) {
	order, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), uintptr(kind), 0, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return order == 0, nil
}

// sharedWithOthers reports whether anything outside process pid may change what
// its thread tid is about to exec: the path, at address name, or what the path
// is relative to. It answers true unless it can see that nothing does. A thread
// waiting for tid in vfork, alone in its process, cannot.
func sharedWithOthers(tid, pid, vforker int, name uintptr) bool {
	// What cannot be compared with itself cannot be compared at all.
	if _, err := kcmp(tid, tid, kcmpVM); err != nil || !privateMapping(tid, name) {
		return true
	}
	waiting := 0
	if vforker != 0 && procStatus(vforker, "Threads") == "1" {
		waiting = vforker
	}
	processes, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, p := range processes {
		other, err := strconv.Atoi(p.Name())
		if err != nil || other == pid || other == waiting {
			continue
		}
		threads, err := os.ReadDir("/proc/" + p.Name() + "/task")
		if err != nil {
			continue // gone
		}
		for _, t := range threads {
			thread, err := strconv.Atoi(t.Name())
			if err != nil {
				continue
			}
			for _, kind := range []int{kcmpVM, kcmpFiles, kcmpFS} {
				same, err := kcmp(tid, thread, kind)
				// One that may not be looked at runs with other credentials
				// than tid has, so it does not share with tid.
				if same || err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
					return true
				}
			}
		}
	}
	return false
}

// privateMapping reports whether address at of thread tid is in memory mapped
// privately, which no other mapping of the same memory can write.
func privateMapping(tid int, at uintptr) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/maps")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		low, high, _ := strings.Cut(f[0], "-")
		from, fromErr := strconv.ParseUint(low, 16, 64)
		to, toErr := strconv.ParseUint(high, 16, 64)
		if fromErr == nil && toErr == nil && uint64(at) >= from && uint64(at) < to {
			return strings.HasSuffix(f[1], "p")
		}
	}
	return false
}

// grant is the privilege a file gives the process that executes it, as far as
// this user does not have it already.
type grant struct {
	setuid, setgid, caps bool
	uid, gid             uint32
	capsBefore           string // the permitted capabilities before the exec
}

// grantOf is what executing path would give process pid.
func grantOf(path string, pid int) grant {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return grant{}
	}
	return grant{
		setuid: st.Mode&unix.S_ISUID != 0 && int(st.Uid) != os.Geteuid(), uid: st.Uid,
		setgid: st.Mode&unix.S_ISGID != 0 && st.Mode&unix.S_IXGRP != 0 && !inGroup(int(st.Gid)), gid: st.Gid,
		caps: hasFileCapabilities(path), capsBefore: procStatus(pid, "CapPrm"),
	}
}

// shownBy reports that process pid holds what the file grants. In a user
// namespace of its own it holds nothing of the kind, whatever it shows.
func (g grant) shownBy(pid int) bool {
	ns, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/user")
	if own, ownErr := os.Readlink("/proc/self/ns/user"); err == nil && ownErr == nil && ns != own {
		return false
	}
	// The second of the real, effective, saved and filesystem ids.
	effective := func(line string, id uint32) bool {
		f := strings.Fields(procStatus(pid, line))
		return len(f) > 1 && f[1] == strconv.FormatUint(uint64(id), 10)
	}
	if g.setuid && effective("Uid", g.uid) || g.setgid && effective("Gid", g.gid) {
		return true
	}
	now := procStatus(pid, "CapPrm")
	return g.caps && now != "" && now != g.capsBefore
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

// tracedHere reports that the calling thread, the tracer's, traces thread tid.
func tracedHere(tid int) bool {
	return procStatus(tid, "TracerPid") == strconv.Itoa(unix.Gettid())
}

// tracedThreadOf reports that the calling thread, the tracer's, traces a thread
// of process pid that has not ended. The first thread of such a process can
// still be shown as over: while another's exec takes its place, or where it has
// ended by itself.
func tracedThreadOf(pid int) bool {
	tasks, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
	if err != nil {
		return false
	}
	return slices.ContainsFunc(tasks, func(task os.DirEntry) bool {
		tid, err := strconv.Atoi(task.Name())
		if err != nil || !tracedHere(tid) {
			return false
		}
		state := procStatus(tid, "State")
		return state != "" && !strings.HasPrefix(state, "Z") && !strings.HasPrefix(state, "X")
	})
}

// result says what has become of the exec so far.
func (r *releasedExec) result() execResult {
	res := r.look()
	if res == execPending || res == execRan || res == execEnded || !tracedThreadOf(r.pid) {
		return res
	}
	// Another thread's exec ends this one, and what is read of it as it goes
	// means nothing. Where there is such a thread the verdict has to hold.
	if r.judged.IsZero() {
		r.judged = time.Now()
	}
	if time.Since(r.judged) < imageSettle {
		return execPending
	}
	return res
}

// look is result on what /proc shows now.
func (r *releasedExec) look() execResult {
	// A process that has ended keeps its credentials until it is reaped.
	if r.grant.shownBy(r.pid) {
		return execRan
	}
	state := procStatus(r.tid, "State")
	if state == "" && r.tid != r.pid {
		// A thread that execs takes over the process id. One that has merely
		// ended leaves the first thread of the process, which is still traced.
		r.tid = r.pid
		state = procStatus(r.tid, "State")
	}
	// The thread let go is traced by nobody here. One under its id that is, is
	// another, whose exec ended it or which outlived it.
	if tracedHere(r.tid) {
		return execEnded
	}
	if state == "" || strings.HasPrefix(state, "Z") {
		if tracedThreadOf(r.pid) {
			return execEnded
		}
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
		if err != nil || same || exec || r.held && time.Since(r.changed) < imageSettle {
			return execPending
		}
	case exec:
		return execUnknown
	}
	// The privilege may have appeared between the look for it and the look at
	// the image.
	if r.grant.shownBy(r.pid) {
		return execRan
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

// file names what the process was let go for.
func (r *releasedExec) file() string { return r.privilege + " program " + r.target }

// letGo is the record written as the process is let go. It does not say that
// the program ran. top says that the process is the session's own.
func (r *releasedExec) letGo(top bool) ExecEvent {
	ev := r.ev
	ev.Unfollowed = "let go before an exec of the " + r.file() + ". Whether that ran is not recorded, and " +
		"what this process and its children run from here on is not in this log unless a later line shows it"
	if top {
		ev.Unfollowed += ". This is the session's own shell, so the command log ends here unless a later line shows otherwise"
	}
	if r.doubt {
		ev.Unsure = unsure
	}
	return ev
}

// kept is the record of an exec that the process is not let go for, because
// another of its threads is.
func (r *releasedExec) kept() ExecEvent {
	ev := r.ev
	ev.Unprivileged = r.file() + ": not let go, because another thread of this process is, so this exec is traced"
	return ev
}

// failed is the record of an exec seen to have failed, of a process that is
// traced again.
func (r *releasedExec) failed() ExecEvent {
	ev := r.ev
	ev.Failed = r.privilege + " program"
	return ev
}

// untraceable is the record of a process that got no privilege and that the
// kernel does not let the tracer have back.
func (r *releasedExec) untraceable() ExecEvent {
	ev := r.ev
	ev.Unfollowed = "it did not get the privilege of the " + r.file() + " and cannot be traced again: " +
		"what this process and its children run is not in this log"
	return ev
}

// abandoned is the record of an exec the tracer has to stop watching. It waits,
// for no longer than the release's deadline, to see whether another program
// runs without privilege, which it then names.
func (r *releasedExec) abandoned() ExecEvent {
	result := r.result()
	for result == execPending {
		time.Sleep(releasePollInterval)
		result = r.result()
	}
	ev := r.ev
	if result == execOther {
		ev = r.instead()
	}
	ev.Unfollowed = "the tracer stopped before it could trace this process again: " +
		"what it and its children run is not in this log"
	r.resume()
	return ev
}

// instead is the record of what a released process is seen to run without the
// privilege it was let go for: another program, or that one.
func (r *releasedExec) instead() ExecEvent {
	ev := readExecEvent(r.tid)
	ev.PID = r.pid
	if ev.Exe == r.target {
		ev.Unprivileged = r.privilege + " program: seen running without it after being let go"
	} else {
		ev.Instead = r.file()
	}
	return ev
}

// The notes of commands that may not have been logged.
const (
	missedBeforeReattach = "what it ran before it was traced again may not be logged"
	foundUntraced        = "started while its parent was not traced, and what it ran before may not be logged"
	cannotBeTraced       = "started while its parent was not traced and cannot be traced, so neither it nor what it starts is logged"
	stillUnfollowed      = "processes may still be running that this log does not follow"
	endedUntraced        = "processes that were not traced have started and ended, and what they ran may not be logged"
)

// untraced returns the processes that nobody traces and that the released one
// may have started: those descended from it, and those started since the release
// that are descended from the tracer, where one whose parent has gone ends up
// (see startTraced). Those already over, and never traced, are returned apart.
// A process still being released, and its descendants, are left as they are:
// attaching would take their privilege.
func (r *releasedExec) untraced(released map[int]*releasedExec) (found, over []int) {
	type proc struct {
		state   string
		parent  int
		started uint64
	}
	all := map[int]proc{}
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil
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
		all[pid] = proc{f[0], parent, started}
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
	self := os.Getpid()
	for pid, p := range all {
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
		if releasing || procStatus(pid, "TracerPid") != "0" {
			continue
		}
		switch {
		case p.state != "Z":
			found = append(found, pid)
		// The child of a traced process was traced too, except of the one that
		// has just been taken back.
		case p.started >= r.since && (p.parent == r.pid || p.parent == self || procStatus(p.parent, "TracerPid") == "0"):
			over = append(over, pid)
		}
	}
	// Oldest first, so that the record reads in order.
	slices.SortFunc(found, func(a, b int) int {
		return cmp.Or(cmp.Compare(all[a].started, all[b].started), cmp.Compare(a, b))
	})
	return found, over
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
const unsure = "named from the path as it was before the exec, which could be changed: the kernel may have been given another file"
