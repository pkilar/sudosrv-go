package logshell

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// An exec of a privileged program is one the tracer lets go for. These tests
// are what happens around that: the exec fails, its arguments are longer than
// is recorded, or the system call only looks like an exec.

func lookSetuidSu(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root keeps privilege under a tracer, so nothing is released")
	}
	su, err := exec.LookPath("su")
	if err != nil || privilegeOf(su) == "" {
		t.Skipf("no setuid su: %v", err)
	}
	return su
}

func bashPath(t *testing.T) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is needed for a shell that survives a failed exec")
	}
	return bash
}

// failingExec is a bash script fragment whose exec of su fails, because the
// environment is too big, and whose shell carries on. A subshell does not
// survive that; a shell of its own does.
func failingExec(su string) string {
	return "shopt -s execfail; export BIG=$(head -c 200000 /dev/zero | tr '\\0' a); exec " + su + "; unset BIG; "
}

func scriptFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.sh")
	writeFileMode(t, path, content+"\n", 0o600)
	return path
}

func (r tracedRun) failed() []ExecEvent {
	return slices.DeleteFunc(slices.Clone(r.events), func(e ExecEvent) bool { return e.Failed == "" })
}

// A shell that survives a failed exec of a privileged program is still in the
// session, and what it runs is still logged.
func TestFailedPrivilegedExecResumesTracing(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	const marker = "after-the-failure"
	survives := failingExec(su) + "/bin/true " + marker
	for name, tc := range map[string]struct {
		top func(script string) string // how the session's shell runs it
		// script is what the shell that survives runs.
		script string
		fails  int
	}{
		"the session's shell": {nil, survives, 1},
		"a child of it":       {func(s string) string { return bash + " " + s + "; :" }, survives, 1},
		"a grandchild":        {func(s string) string { return bash + " -c '" + bash + " " + s + "; :'; :" }, survives, 1},
		"a background job":    {func(s string) string { return bash + " " + s + " & wait" }, survives, 1},
		// A job of its own process group is not stopped, so what it runs at
		// once may be missed; what it runs later is not.
		"a job of a shell with job control": {func(s string) string { return "set -m; " + bash + " " + s + "; :" },
			failingExec(su) + "/bin/sleep 0.5; /bin/true " + marker, 1},
		"two failures in a row": {nil, "shopt -s execfail; export BIG=$(head -c 200000 /dev/zero | tr '\\0' a); exec " +
			su + "; exec " + su + "; unset BIG; /bin/true " + marker, 2},
	} {
		t.Run(name, func(t *testing.T) {
			path := scriptFile(t, tc.script)
			cmd := exec.Command(bash, path)
			if tc.top != nil {
				cmd = exec.Command(bash, "-c", tc.top(path))
			}
			run := runTraced(t, cmd)
			if run.outcome.ExitCode != 0 {
				t.Fatalf("exit %d: %s", run.outcome.ExitCode, run.output)
			}
			if !run.ran(marker) {
				t.Errorf("what ran after the failed exec is not recorded: %+v", run.events)
			}
			failed := run.failed()
			if len(failed) != tc.fails || failed[0].Exe != resolved(t, su) {
				t.Errorf("want %d records of a failed exec of %s, got %+v", tc.fails, su, failed)
			}
			// One record for each time it was let go, none of them saying
			// that su ran.
			got := run.unfollowed()
			if len(got) != tc.fails {
				t.Errorf("want %d records of letting go, got %+v", tc.fails, got)
			}
			for _, e := range got {
				if !strings.Contains(e.Unfollowed, "Whether that ran is not recorded") {
					t.Errorf("record of letting go = %q", e.Unfollowed)
				}
			}
			if strings.Contains(run.output, "Stopped") {
				t.Errorf("a shell saw the tracer stop a job: %s", run.output)
			}
			if run.hooked != 1 {
				t.Errorf("the before-reap hook ran %d times, want 1", run.hooked)
			}
		})
	}
}

// The thread that fails to exec need not be the first, and the others of its
// process stay as they were.
func TestFailedPrivilegedExecOfAThreadResumesTracing(t *testing.T) {
	su := lookSetuidSu(t)
	for _, mode := range []string{"fail-then-run", "fail-then-run-thread"} {
		t.Run(mode, func(t *testing.T) {
			run := runTraced(t, helperCommand(mode, []string{su}))
			if run.outcome.ExitCode != 0 {
				t.Fatalf("exit %d: %s", run.outcome.ExitCode, run.output)
			}
			if len(run.failed()) != 1 || !run.ran("after-the-failure") {
				t.Errorf("events = %+v", run.events)
			}
			if run.hooked != 1 {
				t.Errorf("the before-reap hook ran %d times, want 1", run.hooked)
			}
		})
	}
}

// The session's shell must not notice anything when it has job control and the
// exec succeeds.
func TestReleasedJobIsNotSeenStopped(t *testing.T) {
	probe := privilegedProbe(t)
	line := strings.Join(probe, " ")
	for name, script := range map[string]string{
		"a foreground job": "set -m; " + line + "; echo AFTER",
		"in its own group": "set -m; (" + line + "); echo AFTER",
		"a background job": "set -m; " + line + " & wait; echo AFTER",
		"no job control":   line + "; echo AFTER",
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(bashPath(t), "-c", script)
			cmd.Env = append(os.Environ(), "LC_ALL=C")
			run := runTraced(t, cmd)
			at, after := strings.Index(run.output, "Last password change"), strings.Index(run.output, "AFTER")
			if run.outcome.ExitCode != 0 || at < 0 || after < at || strings.Contains(run.output, "Stopped") {
				t.Errorf("exit %d, output %q", run.outcome.ExitCode, run.output)
			}
		})
	}
}

// refuseReseize makes the kernel appear to refuse to attach again, after the
// first allowed times.
func refuseReseize(t *testing.T, allowed int) {
	t.Helper()
	prev := reseize
	reseize = func(tid int) error {
		if allowed > 0 {
			allowed--
			return prev(tid)
		}
		return syscall.EPERM
	}
	t.Cleanup(func() { reseize = prev })
}

// A process whose parent has gone stays the recorder's to trace, so it is taken
// back like any other. Where the kernel refuses, the record says that what became
// of the exec is not known, also when the tracer stops meanwhile.
func TestFailedPrivilegedExecOfAnOrphan(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	orphan := scriptFile(t, "sleep 0.2; "+failingExec(su)+"sleep 3")
	for name, tc := range map[string]struct {
		wait    string
		refused bool
		want    string
	}{
		"taken back":                                {"sleep 3", false, "setuid program"},
		"refused while the session goes on":         {"sleep 3", true, "cannot be traced again"},
		"the session ends before it is looked into": {"sleep 0.4", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.refused {
				refuseReseize(t, 0)
			}
			// The inner shell exits at once, which orphans its job.
			run := runTraced(t, exec.Command(bash, "-c",
				bash+" -c '"+bash+" "+orphan+" >/dev/null 2>&1 &'; "+tc.wait))
			var about []ExecEvent
			for _, e := range run.events {
				if e.Exe == resolved(t, su) {
					about = append(about, e)
				}
			}
			// The record of letting go, and what was learnt afterwards.
			if len(about) == 0 || !strings.Contains(about[0].Unfollowed, "Whether that ran is not recorded") {
				t.Fatalf("records of su = %+v", about)
			}
			last := about[len(about)-1]
			if tc.want != "" && (len(about) != 2 || !strings.Contains(last.Unfollowed+last.Failed, tc.want)) {
				t.Fatalf("records of su = %+v", about)
			}
			if tc.want != "" && (last.Failed == "") != tc.refused {
				t.Errorf("records of su = %+v", about)
			}
			if strings.Contains(about[0].Unfollowed, "session's own shell") {
				t.Errorf("the session's shell was not replaced: %q", about[0].Unfollowed)
			}
		})
	}
}

func imageNow(t *testing.T, pid int) image {
	t.Helper()
	img, err := imageOf(pid, strconv.IntSize/8)
	if err != nil {
		t.Skipf("cannot read the image of a child: %v", err)
	}
	return img
}

// startSleeper is a process that stays in one system call.
func startSleeper(t *testing.T) (*exec.Cmd, uint64) {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if nr, ok := currentSyscall(cmd.Process.Pid); ok {
			// Not one of those the loader makes on the way.
			time.Sleep(50 * time.Millisecond)
			if now, ok := currentSyscall(cmd.Process.Pid); ok && now == nr {
				return cmd, nr
			}
		}
	}
	t.Skip("cannot see the system call of a child")
	return nil, 0
}

func TestWhatBecameOfAReleasedExec(t *testing.T) {
	cmd, sleeping := startSleeper(t)
	pid := cmd.Process.Pid
	before := imageNow(t, pid)
	// seen is a release of the sleeper that has found nothing changed.
	seen := func() releasedExec {
		return releasedExec{tid: pid, pid: pid, before: before, target: "/elsewhere",
			abi: execABI{execve: sleeping + 1000, execveat: sleeping + 1001, word: strconv.IntSize / 8}, deadline: time.Now().Add(time.Hour)}
	}
	for name, tc := range map[string]struct {
		change func(*releasedExec)
		want   execResult
	}{
		"in another call": {func(*releasedExec) {}, execFailed},
		"the privilege the file grants": {func(r *releasedExec) {
			r.grant = grant{setuid: true, uid: uint32(os.Getuid())}
		}, execRan},
		"the group the file grants": {func(r *releasedExec) {
			r.grant = grant{setgid: true, gid: uint32(os.Getgid())}
		}, execRan},
		"capabilities it did not have": {func(r *releasedExec) {
			r.grant = grant{caps: true, capsBefore: "another set"}
		}, execRan},
		"not the user the file grants": {func(r *releasedExec) {
			r.grant = grant{setuid: true, uid: uint32(os.Getuid()) + 1, setgid: true, gid: uint32(os.Getgid()) + 1}
		}, execFailed},
		"another file runs":       {func(r *releasedExec) { r.before.ino++ }, execOther},
		"the same file run again": {func(r *releasedExec) { r.before.random[0] ^= 1 }, execOther},
		"nothing to compare with": {func(r *releasedExec) { r.before.readable = false }, execUnknown},
		"no such process":         {func(r *releasedExec) { r.pid, r.tid = 1<<30, 1<<30 }, execUnknown},
		// A thread that execs takes over the process id.
		"the thread has gone": {func(r *releasedExec) { r.tid = 1 << 30 }, execFailed},
		"still in execve":     {func(r *releasedExec) { r.abi.execve = sleeping }, execPending},
		"still in execveat":   {func(r *releasedExec) { r.abi.execveat = sleeping }, execPending},
		"a new image, still in execve": {func(r *releasedExec) {
			r.before.ino++
			r.abi.execve = sleeping
		}, execPending},
		"in execve too long": {func(r *releasedExec) {
			r.abi.execve, r.deadline = sleeping, time.Now().Add(-time.Second)
		}, execUnknown},
	} {
		r := seen()
		tc.change(&r)
		if got := r.result(); got != tc.want {
			t.Errorf("%s: result = %d, want %d", name, got, tc.want)
		}
	}

	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.HasPrefix(procStatus(pid, "State"), "T"); {
		if time.Now().After(deadline) {
			t.Fatalf("not stopped: %q", procStatus(pid, "State"))
		}
		time.Sleep(time.Millisecond)
	}
	r := seen()
	r.abi.execve = sleeping // whatever the kernel says of a stopped task
	if got := r.result(); got != execFailed {
		t.Errorf("stopped on the way out of execve: result = %d, want %d", got, execFailed)
	}

	// Stopped, held and in execve is where it was let go to stop. Children's
	// work it did not have then says it has run since.
	r.held, r.reaped = true, reapedWork(pid)
	if nr, ok := currentSyscall(pid); ok {
		r.abi.execve = nr
		if !r.heldThrough() {
			t.Error("a process still stopped in execve is not held through")
		}
		r.reaped = "another"
		if r.heldThrough() {
			t.Error("held through, though it waited for a child since")
		}
	}
}

// An exec still unsettled when the tracer stops is never recorded as traced
// again, and nothing stays stopped on its account.
func TestExecAbandonedByTheTracer(t *testing.T) {
	cmd, sleeping := startSleeper(t)
	pid := cmd.Process.Pid
	before := imageNow(t, pid)
	stateIs := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !strings.HasPrefix(procStatus(pid, "State"), want); {
			if time.Now().After(deadline) {
				t.Fatalf("state = %q, want %s", procStatus(pid, "State"), want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	release := func() *releasedExec {
		return &releasedExec{tid: pid, pid: pid, before: before, target: "/elsewhere",
			privilege: "setuid", abi: execABI{execve: sleeping, execveat: sleeping, word: strconv.IntSize / 8}, held: true,
			deadline: time.Now().Add(100 * time.Millisecond)}
	}

	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stateIs("T")
	got := release().abandoned()
	if got.Failed != "" || !strings.Contains(got.Unfollowed, "before it could trace this process again") {
		t.Errorf("failed exec: %+v", got)
	}
	stateIs("S")

	// One that does not resolve is waited for until its deadline only. A
	// fresh process: the stop changed the call the first one is in.
	cmd, sleeping = startSleeper(t)
	pid = cmd.Process.Pid
	before = imageNow(t, pid)
	started := time.Now()
	got = release().abandoned()
	if waited := time.Since(started); waited < 100*time.Millisecond || waited > releaseDeadline {
		t.Errorf("waited %v", waited)
	}
	if !strings.Contains(got.Unfollowed, "before it could trace this process again") {
		t.Errorf("unresolved exec: %+v", got)
	}

	ran := release()
	ran.grant = grant{setuid: true, uid: uint32(os.Getuid())}
	if got := ran.abandoned(); got.Failed != "" || got.Instead != "" || got.Unfollowed == "" {
		t.Errorf("exec that ran: %+v", got)
	}
}

func TestSharesParentsGroup(t *testing.T) {
	for name, own := range map[string]bool{"the same group": false, "a group of its own": true} {
		cmd := exec.Command("sleep", "60")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: own}
		if err := cmd.Start(); err != nil {
			t.Skipf("sleep: %v", err)
		}
		if got := sharesParentsGroup(cmd.Process.Pid); got == own {
			t.Errorf("%s: sharesParentsGroup = %v", name, got)
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

// The record of letting go does not say that the program ran, and only a record
// of what was seen says more.
func TestReleasedExecRecords(t *testing.T) {
	r := &releasedExec{privilege: "setuid", target: "/usr/bin/su", ev: ExecEvent{PID: 7, Argv: []string{"su"}}}
	const ran = "let go before an exec of the setuid program /usr/bin/su. Whether that ran is not recorded, and " +
		"what this process and its children run from here on is not in this log unless a later line shows it"
	const shell = ". This is the session's own shell, so the command log ends here unless a later line shows otherwise"
	for name, tc := range map[string]struct {
		got  ExecEvent
		want ExecEvent
	}{
		"let go":            {r.letGo(false), ExecEvent{Unfollowed: ran}},
		"the session's own": {r.letGo(true), ExecEvent{Unfollowed: ran + shell}},
		"failed":            {r.failed(), ExecEvent{Failed: "setuid program"}},
		"cannot be traced": {r.untraceable(), ExecEvent{Unfollowed: "it did not get the privilege of the setuid " +
			"program /usr/bin/su and cannot be traced again: what this process and its children run is not in this log"}},
		"another thread's": {r.kept(), ExecEvent{Unprivileged: "setuid program /usr/bin/su: not let go, " +
			"because another thread of this process is, so this exec is traced"}},
	} {
		tc.want.PID, tc.want.Argv = 7, []string{"su"}
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, tc.got, tc.want)
		}
	}
	r.doubt = true
	if got := r.letGo(false); got.Unsure != unsure {
		t.Errorf("a path that could be changed: %+v", got)
	}
}

// An argument vector longer than is recorded says so, with its true size, and
// the end of the record is not taken for the end of the command.
func TestReleasedExecArgumentsCutAreMarked(t *testing.T) {
	su := lookSetuidSu(t)
	released := func(t *testing.T, script string) ExecEvent {
		t.Helper()
		run := runTraced(t, exec.Command("/bin/sh", "-c", script+" >/dev/null; :"))
		got := run.unfollowed()
		if len(got) != 1 {
			t.Fatalf("unfollowed = %+v: %s", got, run.output)
		}
		return got[0]
	}
	last := func(e ExecEvent) string { return e.Argv[len(e.Argv)-1] }

	t.Run("too many", func(t *testing.T) {
		e := released(t, su+" --help $(seq 1100) THE-PAYLOAD")
		if e.Cut != "1103 arguments, 1024 recorded" || len(e.Argv) != 1025 ||
			last(e) != "...[truncated: 1103 arguments, 1024 recorded]" {
			t.Errorf("cut = %q, %d arguments, the last %q", e.Cut, len(e.Argv), last(e))
		}
	})
	t.Run("too long", func(t *testing.T) {
		e := released(t, su+" --help \"$(head -c 40000 /dev/zero | tr '\\0' a)\" AFTER \"$(head -c 100000 /dev/zero | tr '\\0' b)\"")
		want := "2 of the arguments cut at 32768 bytes, the longest of 100000"
		if e.Cut != want || len(e.Argv) != 5 || e.Argv[3] != "AFTER" ||
			e.Argv[2] != strings.Repeat("a", 32768)+"...[truncated, argument of 40000 bytes]" {
			t.Errorf("cut = %q, %d arguments", e.Cut, len(e.Argv))
		}
	})
	t.Run("both", func(t *testing.T) {
		e := released(t, su+" --help \"$(head -c 40000 /dev/zero | tr '\\0' a)\" $(seq 1100)")
		if !strings.HasPrefix(e.Cut, "1103 arguments, 1024 recorded; 1 of the arguments cut") {
			t.Errorf("cut = %q", e.Cut)
		}
	})
	t.Run("just short enough", func(t *testing.T) {
		e := released(t, su+" --help $(seq 1022)")
		if e.Cut != "" || len(e.Argv) != 1024 || last(e) != "1022" {
			t.Errorf("cut = %q, %d arguments, the last %q", e.Cut, len(e.Argv), last(e))
		}
		e = released(t, su+" --help \"$(head -c 32768 /dev/zero | tr '\\0' a)\"")
		if e.Cut != "" || len(last(e)) != 32768 {
			t.Errorf("cut = %q, last of %d bytes", e.Cut, len(last(e)))
		}
	})
}

// What was cut is named in a field of its own, ahead of the command, and the
// mark at the end of the command survives the cutting of a long line.
func TestCommandLogSaysWhatWasCut(t *testing.T) {
	cl := newCaptureLog(t)
	cl.maxLen = 400
	mark := "...[truncated: 2000 arguments, 1024 recorded]"
	cl.Exec(ExecEvent{PID: 1, Argv: []string{"su", strings.Repeat("x", 4000), mark},
		Cut: "2000 arguments, 1024 recorded"})
	cl.Exec(ExecEvent{PID: 1, Argv: []string{"su"}, Failed: "setuid program"})
	got := cl.records()
	if !strings.Contains(got[0], "CUT=2000 arguments, 1024 recorded") || !strings.HasSuffix(got[0], mark) {
		t.Errorf("record = %q", got[0])
	}
	if !strings.Contains(got[1], "EXEC=failed, setuid program: it did not run, and tracing resumed ; CMD=su") {
		t.Errorf("record = %q", got[1])
	}
}

func TestExecNumbersFollowTheCallersABI(t *testing.T) {
	for arch, want := range map[uint32]execABI{
		unix.AUDIT_ARCH_X86_64:  {59, 322, 8},
		unix.AUDIT_ARCH_I386:    {11, 358, 4},
		unix.AUDIT_ARCH_AARCH64: {221, 281, 8},
		unix.AUDIT_ARCH_ARM:     {11, 387, 4},
	} {
		if got := abiOf(arch); got != want {
			t.Errorf("abiOf(%#x) = %+v, want %+v", arch, got, want)
		}
	}
}

// ia32Helper is a 32-bit program named env, so that the tracer stops it at its
// system calls as it does any wrapper.
func ia32Helper(t *testing.T) string {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Skip("needs an amd64 host for a 32-bit x86 program")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	writeFileMode(t, src, `package main

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

func main() {
	switch os.Args[1] {
	case "probe":
		return
	case "olduname":
		// System call 59 is execve to a 64-bit program. To this one it is an
		// old uname, which writes over the path after the tracer has read it.
		var path [512]byte
		copy(path[:], os.Args[2])
		argv := [2]*byte{&path[0], nil}
		syscall.Syscall(59, uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&argv[0])), 0)
		os.Args = []string{"", "", "/bin/true", "after-olduname"}
	}
	c := exec.Command(os.Args[2], os.Args[3:]...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
}
`, 0o600)
	bin := filepath.Join(dir, "env")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, src)
	build.Dir = dir
	build.Env = append(os.Environ(), "GOARCH=386", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build a 32-bit program: %v: %s", err, out)
	}
	if err := exec.Command(bin, "probe").Run(); err != nil {
		t.Skipf("the kernel does not run 32-bit programs: %v", err)
	}
	return bin
}

func Test32BitSystemCallsAreReadByTheirOwnNumbers(t *testing.T) {
	su := lookSetuidSu(t)
	helper := ia32Helper(t)

	t.Run("59 is not an exec", func(t *testing.T) {
		run := runTraced(t, exec.Command("/bin/sh", "-c", helper+" olduname "+su+"; :"))
		if run.outcome.ExitCode != 0 || len(run.unfollowed()) != 0 || len(run.failed()) != 0 {
			t.Fatalf("exit %d, events %+v: %s", run.outcome.ExitCode, run.events, run.output)
		}
		if !run.ran("after-olduname") {
			t.Errorf("tracing stopped: %+v", run.events)
		}
	})

	// And its execve, number 11, is one: the program keeps its privilege and
	// the argument vector, of 4-byte pointers, is read.
	t.Run("11 is", func(t *testing.T) {
		probe := privilegedProbe(t)
		cmd := exec.Command("/bin/sh", "-c", helper+" run "+strings.Join(probe, " ")+"; :")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		run := runTraced(t, cmd)
		got := run.unfollowed()
		if run.outcome.ExitCode != 0 || !strings.Contains(run.output, "Last password change") || len(got) != 1 {
			t.Fatalf("exit %d, unfollowed %+v: %s", run.outcome.ExitCode, got, run.output)
		}
		if !slices.Equal(got[0].Argv, probe) || got[0].Cut != "" {
			t.Errorf("argv = %q, cut %q, want %q", got[0].Argv, got[0].Cut, probe)
		}
	})
}
