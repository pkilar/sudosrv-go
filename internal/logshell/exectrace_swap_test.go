// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_swap_test.go
package logshell

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The tracer decides from a path whether to let a process go, and the kernel
// reads the path again. These are the ways to show the two different programs,
// and what may be lost around a release. Each ends with what ran recorded as
// what it was, or with the record saying that something may be missing; never
// with a record of something that did not happen.

// userProgram puts a program of the user's own at path: a copy of echo, which
// does nothing but print what it is given.
func userProgram(t *testing.T, path string) {
	t.Helper()
	echo, err := os.ReadFile("/bin/echo")
	if err != nil {
		t.Skipf("echo: %v", err)
	}
	writeFileMode(t, path, string(echo), 0o700)
	out, err := exec.Command(path, "works").Output()
	if err != nil || string(out) != "works\n" {
		t.Skipf("a copy of echo does not run under another name: %q, %v", out, err)
	}
}

// ranAs returns the records of the program at exe.
func (r tracedRun) ranAs(exe string) []ExecEvent {
	return slices.DeleteFunc(slices.Clone(r.events), func(e ExecEvent) bool { return e.Exe != exe })
}

func (r tracedRun) dump() string {
	var b strings.Builder
	for _, e := range r.events {
		b.WriteString("\n  exe=" + e.Exe + " argv=" + strings.Join(e.Argv, " ") + " failed=" + e.Failed +
			" unfollowed=" + e.Unfollowed + " instead=" + e.Instead + " missed=" + e.Missed)
	}
	return b.String()
}

// /proc/self, /proc/thread-self and what leads to them name the tracer to the
// tracer and the process to the kernel. In the tracer's working directory x is
// su, in the process's it is the user's own program.
func TestPathsThroughProcSelfAreResolvedAsTheTracee(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	tracerCwd, traceeCwd := t.TempDir(), t.TempDir()
	if err := os.Symlink(su, filepath.Join(tracerCwd, "x")); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(traceeCwd, "x")
	userProgram(t, payload)
	for link, target := range map[string]string{
		"direct":   "/proc/self/cwd/x",
		"indirect": "direct",
		"dir":      "/proc/thread-self",
		"dots":     "/proc/self/cwd/../" + filepath.Base(traceeCwd) + "/x",
	} {
		if err := os.Symlink(target, filepath.Join(traceeCwd, link)); err != nil {
			t.Fatal(err)
		}
	}
	// Enough steps up to reach the root from wherever the temporary directory is.
	real, err := filepath.EvalSymlinks(traceeCwd)
	if err != nil {
		t.Fatal(err)
	}
	toRoot := strings.Repeat("../", strings.Count(real, "/"))
	t.Chdir(tracerCwd)
	for name, command := range map[string]string{
		"/proc/self":                  "/proc/self/cwd/x",
		"/proc/thread-self":           "/proc/thread-self/cwd/x",
		"a link to it":                "./direct",
		"a link to a link to it":      "./indirect",
		"a linked directory in it":    "./dir/cwd/x",
		"a way back up through it":    "./dots",
		"a relative way to /proc":     toRoot + "proc/self/cwd/x",
		"an open descriptor":          "exec 7<x; /dev/fd/7",
		"a child of a job that holds": "set -m; /proc/self/cwd/x",
	} {
		t.Run(name, func(t *testing.T) {
			marker := "payload-" + strconv.Itoa(len(name))
			run := runTraced(t, exec.Command(bash, "-c", "cd "+traceeCwd+"; "+command+" "+marker+"; :"))
			if !strings.Contains(run.output, marker) {
				t.Fatalf("the program did not run: %q", run.output)
			}
			got := run.ranAs(payload)
			if len(got) != 1 || !slices.Contains(got[0].Argv, marker) {
				t.Errorf("not recorded as run:%s", run.dump())
			}
			if len(run.failed()) != 0 || len(run.unfollowed()) != 0 {
				t.Errorf("released:%s", run.dump())
			}
		})
	}
}

// resolveAs answers for another process than this one.
func TestResolveAsTheTracee(t *testing.T) {
	dir := t.TempDir()
	writeFileMode(t, filepath.Join(dir, "f"), "", 0o600)
	for link, target := range map[string]string{
		"self":     "/proc/self/cwd/f",
		"thread":   "/proc/thread-self/cwd/f",
		"absolute": filepath.Join(dir, "f"),
		"loop":     "loop",
		"nowhere":  "absent",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sleep", "60")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid
	proc := "/proc/" + strconv.Itoa(pid)
	want, err := os.Stat(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"f", "self", "thread", "absolute", "/proc/self/cwd/f", "./../" + filepath.Base(dir) + "//f"} {
		from := proc + "/cwd"
		if filepath.IsAbs(name) {
			from = proc + "/root"
		}
		path, _, ok := resolveAs(pid, from, name)
		if !ok {
			t.Errorf("%s: not followed", name)
			continue
		}
		if got, err := os.Stat(path); err != nil || !os.SameFile(want, got) {
			t.Errorf("%s: %s is another file: %v", name, path, err)
		}
	}
	for _, name := range []string{"loop", "nowhere", "absent/f"} {
		if path, _, ok := resolveAs(pid, proc+"/cwd", name); ok {
			t.Errorf("%s: followed to %s", name, path)
		}
	}
	// Whether someone other than root can change where a path leads.
	root := proc + "/root"
	for name, want := range map[string]bool{"/usr/bin/env": false, filepath.Join(dir, "f"): true} {
		_, changeable, ok := resolveAs(pid, root, name)
		if !ok || changeable != want {
			t.Errorf("%s: changeable = %v (followed %v), want %v", name, changeable, ok, want)
		}
	}
}

// swapped runs script, in which the tracer is shown su at the name it returns
// and the kernel then finds target there.
func swapped(t *testing.T, target string, script func(name string) string) tracedRun {
	t.Helper()
	su, bash := lookSetuidSu(t), bashPath(t)
	name := filepath.Join(t.TempDir(), "x")
	if err := os.Symlink(su, name); err != nil {
		t.Fatal(err)
	}
	prev := releaseDecided
	releaseDecided = func() {
		if err := os.Remove(name); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { releaseDecided = prev })
	cmd := exec.Command(bash, "-c", script(name))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return runTracedWithin(t, 30*time.Second, cmd)
}

// runTracedWithin is runTraced for a session that a fault in the tracer can
// leave stopped for good: after bound it fails the test and kills the session,
// which cmd must lead.
func runTracedWithin(t *testing.T, bound time.Duration, cmd *exec.Cmd) tracedRun {
	t.Helper()
	var timer *time.Timer
	done := make(chan struct{})
	run := runTracedSetID(t, SetIDRelease, cmd, childStartHooks{started: func(cmd *exec.Cmd) {
		session := cmd.Process.Pid
		timer = time.AfterFunc(bound, func() {
			defer close(done)
			t.Errorf("the traced session had not ended after %v", bound)
			killSession(t, session)
		})
	}})
	if timer != nil && !timer.Stop() {
		<-done
	}
	return run
}

// killSession kills every process of the session led by process leader.
func killSession(t *testing.T, leader int) {
	t.Helper()
	processes, err := os.ReadDir("/proc")
	if err != nil {
		t.Error(err)
		return
	}
	for _, p := range processes {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		if f := statFields(pid); f != nil && f[3] == strconv.Itoa(leader) {
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
				t.Error(err)
			}
		}
	}
}

// A path changed between the look and the exec has the kernel run something
// else. That is what is recorded, and it is traced.
func TestAProgramSwappedInForAPrivilegedOneIsRecorded(t *testing.T) {
	payload := filepath.Join(t.TempDir(), "payload")
	userProgram(t, payload)
	for name, tc := range map[string]struct {
		jobs string
	}{"held": {""}, "a job that cannot be held": {"set -m; "}} {
		t.Run(name, func(t *testing.T) {
			// Long enough for the program to be there when it is looked at.
			run := swapped(t, bashPath(t), func(x string) string {
				return tc.jobs + x + " -c 'echo SWAPPED; /bin/sleep 0.5; /bin/true after-the-swap; :'; :"
			})
			if !strings.Contains(run.output, "SWAPPED") {
				t.Fatalf("the program did not run: %q", run.output)
			}
			var got ExecEvent
			for _, e := range run.events {
				if e.Instead != "" {
					got = e
				}
			}
			bash, err := filepath.EvalSymlinks(bashPath(t))
			if err != nil {
				t.Fatal(err)
			}
			if got.Exe != bash || !slices.Contains(got.Argv, "-c") || !strings.Contains(got.Instead, "setuid program") {
				t.Errorf("what ran instead is not recorded:%s", run.dump())
			}
			if (got.Missed == "") != (tc.jobs == "") {
				t.Errorf("missed = %q", got.Missed)
			}
			if !run.ran("after-the-swap") {
				t.Errorf("not traced again:%s", run.dump())
			}
			// That su was let go for is all that is said of it.
			if len(run.failed()) != 0 || len(run.unfollowed()) != 1 ||
				!strings.Contains(run.unfollowed()[0].Unfollowed, "Whether that ran is not recorded") {
				t.Errorf("said of su what did not happen:%s", run.dump())
			}
		})
	}
	t.Run("another file", func(t *testing.T) {
		run := swapped(t, payload, func(x string) string { return x + " SWAPPED; :" })
		got := run.ranAs(payload)
		if len(got) != 1 || got[0].Instead == "" || !slices.Contains(got[0].Argv, "SWAPPED") || got[0].Missed != "" {
			t.Errorf("not recorded:%s", run.dump())
		}
	})
	// One that is over before anybody looks can have left processes behind.
	t.Run("over, leaving a child", func(t *testing.T) {
		prev := releaseDetached
		releaseDetached = func() { time.Sleep(500 * time.Millisecond) }
		t.Cleanup(func() { releaseDetached = prev })
		run := swapped(t, bashPath(t), func(x string) string {
			return "set -m; " + x + " -c '(/bin/sleep 1; /bin/echo left-behind) & exit 0'; /bin/sleep 2"
		})
		if !run.ran("left-behind") {
			t.Errorf("not recorded:%s", run.dump())
		}
		got := run.unfollowed()
		if len(got) != 1 || got[0].Unsure == "" {
			t.Errorf("records:%s", run.dump())
		}
	})
	// One that is over before anybody looks has shown nothing, and the record
	// does not say that su ran and leave it at that.
	t.Run("over before it is looked at", func(t *testing.T) {
		prev := releaseDetached
		releaseDetached = func() { time.Sleep(time.Second) }
		t.Cleanup(func() { releaseDetached = prev })
		run := swapped(t, payload, func(x string) string { return "set -m; " + x + " SWAPPED; /bin/sleep 2" })
		got := run.unfollowed()
		if len(got) != 1 || !strings.Contains(got[0].Unfollowed, "Whether that ran is not recorded") ||
			len(run.failed()) != 0 {
			t.Errorf("records:%s", run.dump())
		}
	})
}

// A privileged program that runs cannot be looked at. Reached by a path the
// user can change, its record says that it is named from the path alone.
func TestAPrivilegedProgramByAChangeablePathIsNotVouchedFor(t *testing.T) {
	chage, err := exec.LookPath("chage")
	if err != nil {
		t.Skip("needs chage")
	}
	chage, err = filepath.EvalSymlinks(chage)
	if err != nil || privilegeOf(chage) == "" {
		t.Skipf("%s grants no privilege: %v", chage, err)
	}
	link := filepath.Join(t.TempDir(), "x")
	if err := os.Symlink(chage, link); err != nil {
		t.Fatal(err)
	}
	user := strconv.Itoa(os.Getuid())
	for name, tc := range map[string]struct {
		path  string
		doubt bool
	}{"by its own path": {chage, false}, "by a link of the user's": {link, true}} {
		t.Run(name, func(t *testing.T) {
			// An exit code of its own, so that the shell waits for it.
			run := runTraced(t, exec.Command(bashPath(t), "-c", tc.path+" -l "+user+" >/dev/null 2>&1; :"))
			got := run.unfollowed()
			// Root keeps privilege under a tracer and nothing is let go: it
			// reaches here only where the program changes its group. Its record
			// names the file that ran, or says that it could not be looked at.
			if os.Geteuid() == 0 {
				named := slices.IndexFunc(run.events, func(e ExecEvent) bool {
					return slices.Contains(e.Argv, tc.path)
				})
				if len(got) != 0 || named < 0 || run.events[named].Exe != chage && run.events[named].Unsure != unlooked {
					t.Errorf("want nothing let go, and %s named or marked as not looked at:%s", chage, run.dump())
				}
				return
			}
			// Without kcmp, which container seccomp profiles refuse, nothing
			// rules out that another process can rewrite the path.
			doubt := tc.doubt || !canCompareMemory()
			if len(got) != 1 || (got[0].Unsure != "") != doubt {
				t.Errorf("want one released program, unsure %v:%s", doubt, run.dump())
			}
		})
	}
}

// A command run long after a failed exec, by a process started right after it,
// while the shell could not be held.
func TestProcessesStartedWhileNotTracedAreTracedAgain(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	const marker = "started-meanwhile"
	for name, start := range map[string]string{
		"a child": "(/bin/sleep 1; /bin/echo " + marker + ") & wait",
		// Its parent is gone before the tracer looks.
		"an orphan":                  "( (/bin/sleep 1; /bin/echo " + marker + ") & ); /bin/sleep 2",
		"an orphan in a new session": "/usr/bin/setsid -f " + bashPath(t) + " -c '/bin/sleep 1; /bin/echo " + marker + "'; /bin/sleep 2",
	} {
		t.Run(name, func(t *testing.T) {
			prev := releaseDetached
			releaseDetached = func() { time.Sleep(300 * time.Millisecond) }
			t.Cleanup(func() { releaseDetached = prev })
			inner := scriptFile(t, failingExec(su)+start)
			cmd := exec.Command(bash, "-c", "set -m; "+bash+" "+inner+"; :")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

			run := runTraced(t, cmd)

			if !run.ran(marker) {
				t.Errorf("not recorded:%s", run.dump())
			}
			if failed := run.failed(); len(failed) != 1 || failed[0].Missed == "" {
				t.Errorf("the record of the failed exec does not say something may be missing:%s", run.dump())
			}
			if !slices.ContainsFunc(run.events, func(e ExecEvent) bool { return e.Missed == foundUntraced }) {
				t.Errorf("nothing is recorded as found:%s", run.dump())
			}
		})
	}
}

// Where a process found in that way cannot be attached to, the record says that
// neither it nor what it starts is logged.
func TestAProcessThatCannotBeTracedAgainIsNamed(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	prev := releaseDetached
	releaseDetached = func() { time.Sleep(300 * time.Millisecond) }
	t.Cleanup(func() { releaseDetached = prev })
	// The shell that failed is taken back; its child is not.
	refuseReseize(t, 1)
	inner := scriptFile(t, failingExec(su)+"/bin/sleep 1 & wait")
	cmd := exec.Command(bash, "-c", "set -m; "+bash+" "+inner+"; :")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	run := runTraced(t, cmd)

	if !slices.ContainsFunc(run.events, func(e ExecEvent) bool {
		return e.Missed == cannotBeTraced && slices.Contains(e.Argv, "/bin/sleep")
	}) {
		t.Errorf("the process that was not traced again is not named:%s", run.dump())
	}
}

// SIGCONT from any process of the user discards the stop that holds a shell, and
// nothing shows that it was sent.
func TestForkRightAfterAFailedExecWithSIGCONT(t *testing.T) {
	su := lookSetuidSu(t)
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("needs gcc")
	}
	src := filepath.Join(t.TempDir(), "race.c")
	writeFileMode(t, src, `#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
int main(int c, char **v) {
	pid_t q = fork();
	if (q == 0) {
		static char big[200000];
		memset(big, 'a', sizeof big - 1);
		char *a[] = {v[1], big, 0};
		char *e[] = {0};
		usleep(20000);
		execve(v[1], a, e);
		if (fork() == 0) { sleep(1); execl("/bin/echo", "echo", "after-sigcont", (char *)0); _exit(1); }
		wait(0);
		_exit(0);
	}
	int st;
	while (waitpid(q, &st, WNOHANG) == 0)
		for (int i = 0; i < 64; i++)
			kill(q, SIGCONT);
	return 0;
}
`, 0o600)
	bin := filepath.Join(t.TempDir(), "race")
	if out, err := exec.Command(gcc, "-O1", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v: %s", err, out)
	}
	for range 8 {
		run := runTraced(t, exec.Command(bin, su))
		if !strings.Contains(run.output, "after-sigcont") {
			continue // the exec had not been reached
		}
		if !run.ran("after-sigcont") {
			t.Fatalf("not recorded:%s", run.dump())
		}
	}
}

// A setgid file of the user's own, to one of their subordinate groups, is not a
// program root installed: it is traced, and so is what it runs.
func TestASetIDFileTheUserMadeIsTraced(t *testing.T) {
	bash := bashPath(t)
	if os.Geteuid() == 0 {
		t.Skip("root keeps privilege under a tracer")
	}
	// The temporary directory is often mounted nosuid, which hides the bits.
	dir, err := os.MkdirTemp("/var/tmp", "logsh-setgid")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	own := filepath.Join(dir, "own")
	program, err := os.ReadFile(bash)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, own, string(program), 0o700)
	needUserNamespace(t)
	if out, err := exec.Command("unshare", "--map-auto", "--map-root-user", "sh", "-c",
		`chgrp 1 "$1" && chmod 2755 "$1"`, "sh", own).CombinedOutput(); err != nil {
		t.Skipf("needs a subordinate gid: %v: %s", err, out)
	}
	if privilege, _ := grantedBy(own); privilege != "setgid" {
		t.Skipf("the bit grants nothing here: %q", privilege)
	}
	if got := privilegeOf(own); got != "" {
		t.Errorf("privilegeOf = %q for a file of uid %d", got, os.Getuid())
	}

	run := runTraced(t, exec.Command(bash, "-c", own+" -p -c '/bin/echo from-the-users-own; :'; :"))

	if !run.ran("from-the-users-own") || len(run.unfollowed()) != 0 {
		t.Errorf("let go:%s", run.dump())
	}
	if got := run.ranAs(own); len(got) != 1 || !strings.HasPrefix(got[0].Unprivileged, "setgid program") {
		t.Errorf("the record does not say the program got no privilege:%s", run.dump())
	}
}

func TestCommandLogSaysWhatMayBeMissing(t *testing.T) {
	cl := newCaptureLog(t)
	cl.Exec(ExecEvent{PID: 1, Exe: "/home/u/x", Argv: []string{"x"}, Instead: "setuid program /usr/bin/su",
		Missed: missedBeforeReattach})
	cl.Exec(ExecEvent{PID: 2, Argv: []string{"su"}, Failed: "setuid program", Missed: missedBeforeReattach})
	got := cl.records()
	for i, want := range []string{
		"EXEC=seen after letting go for the setuid program /usr/bin/su: this runs without its privilege, " +
			"and whether that program ran before is not recorded ; MISSED=" + missedBeforeReattach + " ; CMD=x",
		"tracing resumed ; MISSED=" + missedBeforeReattach + " ; CMD=su",
	} {
		if !strings.Contains(got[i], want) {
			t.Errorf("record = %q, want %q in it", got[i], want)
		}
	}
}

// canCompareMemory reports whether the kernel lets this process compare address
// spaces, which the tracer needs to vouch for a path it read from one.
func canCompareMemory() bool {
	_, err := kcmp(os.Getpid(), os.Getpid(), kcmpVM)
	return err == nil
}

// The arguments are the caller's to choose, so a record with nothing but them
// must not pass for one that names the file. A process that has ended and is
// not yet reaped cannot be looked at, whoever asks.
func TestRecordSaysWhenTheFileCouldNotBeLookedAt(t *testing.T) {
	cmd := exec.Command(bashPath(t), "-c", ":")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EINTR) {
			t.Fatal(err)
		}
	}
	if ev := readExecEvent(cmd.Process.Pid); ev.Exe != "" || ev.Unsure != unlooked {
		t.Errorf("of a process that cannot be looked at: exe %q, unsure %q", ev.Exe, ev.Unsure)
	}
	if ev := readExecEvent(os.Getpid()); ev.Exe == "" || ev.Unsure != "" {
		t.Errorf("of a process that can: exe %q, unsure %q", ev.Exe, ev.Unsure)
	}
}
