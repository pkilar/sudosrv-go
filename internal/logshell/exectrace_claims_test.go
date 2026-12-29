package logshell

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// What the command log claims once a process has been let go for a set-id
// program. A record says no more than the tracer knows: that the process was
// let go, and afterwards only what it saw.

// lookSetuidSudo is the sudo that these tests have fail to execute, or run with
// -V only, which prints versions.
func lookSetuidSudo(t *testing.T) string {
	t.Helper()
	const sudo = "/usr/bin/sudo"
	if os.Geteuid() == 0 || privilegeOf(sudo) == "" {
		t.Skip("needs a setuid sudo and an unprivileged tracer")
	}
	return sudo
}

// compileC builds a program named "sh", so that the tracer stops it at its
// system calls as it does any shell.
func compileC(t *testing.T, src string) string {
	t.Helper()
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("needs gcc")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "p.c")
	writeFileMode(t, file, src, 0o600)
	bin := filepath.Join(dir, "sh")
	if out, err := exec.CommandContext(t.Context(), cc, "-O0", "-pthread", "-o", bin, file).CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v: %s", err, out)
	}
	return bin
}

// runUnderShell runs a program as a child of the session's shell.
func runUnderShell(t *testing.T, line string) tracedRun {
	t.Helper()
	return runTraced(t, exec.Command(bashPath(t), "--norc", "--noprofile", "-c", line+"; true"))
}

// cFailingExec has fail_exec(), an execve of sudo that the kernel refuses for
// the size of its environment, and run(word), a command in a child. alarm ends
// a program that waits for something that never comes. Where the command does
// not run, run says why on stderr, which the tests read with the output.
const cFailingExec = `
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char big[200002];

static void fail_exec(void) {
	char *argv[] = {"/usr/bin/sudo", "-V", 0};
	char *envp[] = {big, 0};
	memset(big, 'a', sizeof big - 1);
	big[0] = 'B';
	big[1] = '=';
	execve(argv[0], argv, envp);
}

/* say writes a line to stderr with one write(2) and through no stream: a child
 * of a process with threads must not wait for a lock that one of them held. */
static void say(const char *fmt, ...) {
	char line[160];
	va_list ap;
	int n;
	va_start(ap, fmt);
	n = vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	if (n >= (int)sizeof line)
		n = sizeof line - 1;
	if (n > 0 && write(2, line, n) < 0) {
	}
}

/* What run says does not hold the word, which would read as the command having
 * run. */
static void run(const char *word) {
	int status = 0;
	pid_t p = fork();
	if (p < 0) {
		say("run: fork failed, errno %d\n", errno);
		return;
	}
	if (p == 0) {
		execl("/bin/echo", "echo", word, (char *)0);
		say("run: exec of /bin/echo failed, errno %d\n", errno);
		_exit(127);
	}
	if (waitpid(p, &status, 0) != p)
		say("run: waitpid failed, errno %d\n", errno);
	else if (WIFSIGNALED(status))
		say("run: echo was killed by signal %d\n", WTERMSIG(status));
	else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		say("run: echo ended with wait status %#x\n", status);
}
`

// sudoRecords are the records about the program at path, each of which must be
// one that does not say it ran.
func sudoRecords(t *testing.T, r tracedRun, path string) (letGo, failed, other []ExecEvent) {
	t.Helper()
	// What path leads to: where sudo is sudo-rs it is a link.
	path = resolved(t, path)
	for _, e := range r.events {
		switch {
		case strings.Contains(e.Instead, path):
			other = append(other, e)
		case e.Exe != path:
		case strings.Contains(e.Unfollowed, "Whether that ran is not recorded"):
			letGo = append(letGo, e)
		case e.Failed != "":
			failed = append(failed, e)
		case e.Unprivileged != "":
			other = append(other, e)
		default:
			t.Errorf("a record says %s ran: %+v", path, e)
		}
	}
	return letGo, failed, other
}

func summaries(r tracedRun) []string {
	var s []string
	for _, e := range r.events {
		if e.Summary != "" {
			s = append(s, e.Summary)
		}
	}
	return s
}

// A user namespace of the process's own changes its capabilities. That is not
// the privilege of the file it was let go for, so it is taken back.
func TestFailedExecThenNewUserNamespaceIsTracedAgain(t *testing.T) {
	sudo := lookSetuidSudo(t)
	bin := compileC(t, cFailingExec+`
int main(void) {
	setpgid(0, 0); /* a job of its own: watched, not stopped */
	fail_exec();
	if (unshare(CLONE_NEWUSER) != 0)
		return 3;
	usleep(300000);
	run("after-the-namespace");
	return 0;
}
`)
	r := runUnderShell(t, bin)
	if !strings.Contains(r.output, "after-the-namespace") {
		t.Skipf("unprivileged user namespaces unavailable: %q", r.output)
	}
	if !r.ran("after-the-namespace") {
		t.Errorf("not recorded:%s", r.dump())
	}
	letGo, failed, _ := sudoRecords(t, r, sudo)
	if len(letGo) != 1 || len(failed) != 1 {
		t.Errorf("want sudo let go once, then seen to have failed:%s", r.dump())
	}
}

// The same with a shell, which goes on to another program before anyone may
// have looked: whether the tracer sees the failure or the next program, nothing
// says that sudo ran.
func TestFailedExecThenUnshareFromAShellIsTracedAgain(t *testing.T) {
	sudo := lookSetuidSudo(t)
	if out, err := exec.CommandContext(t.Context(), "unshare", "-r", "true").CombinedOutput(); err != nil {
		t.Skipf("unprivileged user namespaces unavailable: %v: %s", err, out)
	}
	for name, wait := range map[string]string{"at once": "", "later": "sleep 0.3; "} {
		t.Run(name, func(t *testing.T) {
			script := scriptFile(t, `set -m
bash --norc --noprofile -c 'shopt -s execfail
  export BIG=$(head -c 200000 /dev/zero | tr "\0" a)
  exec /usr/bin/sudo -V
  unset BIG
  exec unshare -r /bin/sh -c "`+wait+`/bin/echo from-the-namespace"' 2>/dev/null
true`)
			r := runTraced(t, exec.Command(bashPath(t), "--norc", "--noprofile", script))
			if !strings.Contains(r.output, "from-the-namespace") {
				t.Fatalf("the command did not run: %q", r.output)
			}
			// Run at once it may all be over before the tracer is back, which
			// is what the record of letting go is for.
			if wait != "" && !r.ran("from-the-namespace") {
				t.Errorf("not recorded:%s", r.dump())
			}
			letGo, failed, other := sudoRecords(t, r, sudo)
			if len(letGo) != 1 || (wait != "" && len(failed)+len(other) != 1) {
				t.Errorf("records of sudo:%s", r.dump())
			}
		})
	}
}

// Two threads of one process exec a privileged program. Only one is let go at a
// time, so the second cannot push the first out of sight.
const cTwoThreads = cFailingExec + `
static atomic_int a_failed, go_ahead;
static int then_sleep, second_succeeds;

static void *other(void *unused) {
	fail_exec();
	atomic_store(&a_failed, 1);
	while (!atomic_load(&go_ahead)) {
	}
	if (then_sleep)
		usleep(500000); /* in a call, where the tracer can tell */
	run("by-the-first-thread");
	return 0;
}

int main(int argc, char **argv) {
	pthread_t t;
	pid_t parents = getpgid(getppid());
	alarm(20);
	then_sleep = argc > 1 && !strcmp(argv[1], "sleep");
	second_succeeds = argc > 1 && !strcmp(argv[1], "succeed");
	setpgid(0, 0); /* the first release is watched, not stopped */
	pthread_create(&t, 0, other, 0);
	while (!atomic_load(&a_failed)) {
	}
	setpgid(0, parents);
	if (second_succeeds)
		execl("/usr/bin/sudo", "sudo", "-V", (char *)0);
	fail_exec();
	usleep(100000);
	atomic_store(&go_ahead, 1);
	pthread_join(t, 0);
	run("by-the-main-thread");
	return 0;
}
`

func TestOnlyOneThreadOfAProcessIsLetGo(t *testing.T) {
	sudo := lookSetuidSudo(t)
	bin := compileC(t, cTwoThreads)
	refused := func(e ExecEvent) bool { return strings.Contains(e.Unprivileged, "not let go") }

	t.Run("the first is taken back", func(t *testing.T) {
		r := runUnderShell(t, bin+" sleep")
		for _, marker := range []string{"by-the-first-thread", "by-the-main-thread"} {
			if !strings.Contains(r.output, marker) || !r.ran(marker) {
				t.Errorf("%s not run and recorded: %q%s", marker, r.output, r.dump())
			}
		}
		letGo, failed, _ := sudoRecords(t, r, sudo)
		if len(letGo) != 1 || len(failed) != 1 || !slices.ContainsFunc(r.events, refused) {
			t.Errorf("want one thread let go and the other not:%s", r.dump())
		}
	})
	// A thread that stays in its own code cannot be told from one still in
	// execve, and what it starts meanwhile is not recorded: the record of
	// letting go is what says so.
	t.Run("the first is busy", func(t *testing.T) {
		r := runUnderShell(t, bin+" spin")
		letGo, _, _ := sudoRecords(t, r, sudo)
		if len(letGo) != 1 || !slices.ContainsFunc(r.events, refused) || !r.ran("by-the-main-thread") {
			t.Errorf("records:%s", r.dump())
		}
		if len(summaries(r)) != 1 {
			t.Errorf("summaries = %q", summaries(r))
		}
	})
	// The second exec ends the first thread, and so the release.
	t.Run("the second succeeds", func(t *testing.T) {
		r := runUnderShell(t, bin+" succeed")
		lost := func(e ExecEvent) bool { return strings.HasSuffix(e.Unprivileged, "executed while traced") }
		if !slices.ContainsFunc(r.events, refused) || !slices.ContainsFunc(r.events, lost) {
			t.Errorf("want the second exec traced and without privilege: %q%s", r.output, r.dump())
		}
		want := "processes let go for a set-id program: 1, of which traced again: 1. Commands may be missing from this log"
		if got := summaries(r); !slices.Equal(got, []string{want}) {
			t.Errorf("summaries = %q", got)
		}
	})
}

// The thread let go may be the first one, whose id the exec of another takes
// over. That other is traced, and nothing may say the process is not.
func TestExecByAnotherThreadEndsTheRelease(t *testing.T) {
	sudo := lookSetuidSudo(t)
	bin := compileC(t, cFailingExec+`
static void *other(void *unused) {
	usleep(200000);
	execl("/bin/echo", "echo", "by-the-other-thread", (char *)0);
	return 0;
}

int main(void) {
	pthread_t t;
	alarm(20);
	setpgid(0, 0);
	pthread_create(&t, 0, other, 0);
	fail_exec();
	for (;;) {
	}
}
`)
	for range 20 {
		r := runUnderShell(t, bin)
		if !strings.Contains(r.output, "by-the-other-thread") || !r.ran("by-the-other-thread") {
			t.Fatalf("not run and recorded: %q%s", r.output, r.dump())
		}
		letGo, failed, _ := sudoRecords(t, r, sudo)
		want := "processes let go for a set-id program: 1, of which traced again: 1. Commands may be missing from this log"
		if len(letGo) != 1 || len(failed) != 0 || !slices.Equal(summaries(r), []string{want}) ||
			slices.ContainsFunc(r.events, func(e ExecEvent) bool { return strings.Contains(e.Unfollowed, "cannot be traced") }) {
			t.Fatalf("records:%s %q", r.dump(), summaries(r))
		}
	}
}

func TestAThreadTheTracerStillHasIsNotTheOneLetGo(t *testing.T) {
	// The thread that attaches is the tracer.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Skipf("tracing unavailable: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || !ws.Stopped() {
		t.Fatalf("not stopped: %v %v", ws, err)
	}
	for name, tid := range map[string]int{"under the same id": pid, "gone": 1 << 30} {
		r := releasedExec{tid: tid, pid: pid, abi: execABI{word: strconv.IntSize / 8}, deadline: time.Now().Add(time.Hour)}
		if got := r.result(); got != execEnded {
			t.Errorf("%s: result = %d, want %d", name, got, execEnded)
		}
	}
}

// The first thread of a process is shown as over while another's exec takes its
// place, and after it has ended by itself. The process is still the tracer's.
func TestAProcessWhoseFirstThreadIsOverIsStillTraced(t *testing.T) {
	bin := compileC(t, `
#include <pthread.h>
#include <unistd.h>

static void *other(void *unused) {
	sleep(60);
	return 0;
}

int main(void) {
	pthread_t t;
	pthread_create(&t, 0, other, 0);
	pthread_exit(0);
}
`)
	// The thread that attaches is the tracer.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.CommandContext(t.Context(), bin)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var second int
	t.Cleanup(func() { _ = cmd.Wait() })
	// A traced thread that has ended holds up the wait for its process until
	// its tracer has reaped it.
	t.Cleanup(func() {
		if second != 0 {
			var ws unix.WaitStatus
			_, _ = unix.Wait4(second, &ws, unix.WALL, nil)
		}
	})
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid
	for deadline := time.Now().Add(10 * time.Second); second == 0; time.Sleep(time.Millisecond) {
		tasks, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("the first thread did not end: %v", err)
		}
		if !strings.HasPrefix(procStatus(pid, "State"), "Z") {
			continue
		}
		for _, task := range tasks {
			if tid, err := strconv.Atoi(task.Name()); err == nil && tid != pid {
				second = tid
			}
		}
	}
	r := releasedExec{tid: pid, pid: pid, abi: execABI{word: strconv.IntSize / 8}, deadline: time.Now().Add(time.Hour)}
	if got := r.result(); got != execUnknown {
		t.Errorf("with nothing traced: result = %d, want %d", got, execUnknown)
	}
	if err := unix.PtraceSeize(second); err != nil {
		t.Skipf("tracing unavailable: %v", err)
	}
	if got := r.result(); got != execEnded {
		t.Errorf("with another thread traced: result = %d, want %d", got, execEnded)
	}
}

// releaseSignal makes the tracer's decision to let go visible to a program that
// waits for the file it returns to hold "1".
func releaseSignal(t *testing.T) string {
	t.Helper()
	flag := filepath.Join(t.TempDir(), "flag")
	writeFileMode(t, flag, "0", 0o600)
	prev := releaseDecided
	t.Cleanup(func() { releaseDecided = prev })
	releaseDecided = func() {
		// In place: the file is mapped, and must not be truncated meanwhile.
		f, err := os.OpenFile(flag, os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteAt([]byte("1"), 0)
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			t.Error(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return flag
}

// A path in memory that another process can write may not be the one the kernel
// is given: the record of letting go says so.
const cRewrittenPath = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static char own[64] = "/usr/bin/sudo";
static char stack[1 << 16];
static volatile char *flag;
static char *path = own;

static int child(void *unused) {
	char *argv[] = {path, "-V", 0};
	char *envp[] = {0};
	usleep(100000); /* for the parent to be waiting for the flag */
	execve(path, argv, envp);
	return 127;
}

int main(int argc, char **argv) {
	int fd = open(argv[2], O_RDWR);
	alarm(20);
	flag = mmap(0, 1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (!strcmp(argv[1], "clone")) {
		/* shares the address space, and is not a thread */
		clone(child, stack + sizeof stack, CLONE_VM | SIGCHLD, 0);
	} else {
		/* shares only the page the path is in */
		path = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		strcpy(path, own);
		if (fork() == 0)
			return child(0);
	}
	while (*flag != '1') {
	}
	strcpy(path, "/usr/bin/su");
	wait(0);
	return 0;
}
`

func TestPathInSharedMemoryIsNotVouchedFor(t *testing.T) {
	sudo := lookSetuidSudo(t)
	if privilegeOf("/usr/bin/su") == "" {
		t.Skip("needs a setuid su")
	}
	bin := compileC(t, cRewrittenPath)
	for name, mode := range map[string]string{"one address space": "clone", "one mapping": "mmap"} {
		t.Run(name, func(t *testing.T) {
			r := runUnderShell(t, bin+" "+mode+" "+releaseSignal(t))
			if !strings.Contains(r.output, "util-linux") {
				t.Fatalf("su did not run: %q", r.output)
			}
			letGo, _, _ := sudoRecords(t, r, sudo)
			if len(letGo) != 1 || letGo[0].Unsure == "" {
				t.Errorf("su ran, and the record of letting go for sudo is not marked:%s", r.dump())
			}
		})
	}
}

// A child of vfork shares its parent's memory, but the parent waits: a program
// with one thread cannot rewrite the path, and no doubt is recorded.
func TestExecByAVforkedChildIsNotDoubted(t *testing.T) {
	sudo := lookSetuidSudo(t)
	bin := compileC(t, `
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
	char *argv[] = {"/usr/bin/sudo", "-V", 0};
	if (vfork() == 0) {
		execv(argv[0], argv);
		_exit(127);
	}
	wait(0);
	return 0;
}
`)
	r := runUnderShell(t, bin)
	letGo, _, _ := sudoRecords(t, r, sudo)
	// Without kcmp, which container seccomp profiles refuse, the tracer cannot
	// tell that the waiting parent is all that shares the memory.
	doubt := !canCompareMemory()
	if len(letGo) != 1 || (letGo[0].Unsure != "") != doubt {
		t.Errorf("want one record of letting go, unsure %v:%s", doubt, r.dump())
	}
}

// Capabilities held in a user namespace of its own are not those of a file.
func TestCapabilitiesInAUserNamespaceAreNotTheFilesGrant(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "unshare", "-r", "sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("unshare: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid
	own, err := os.Readlink("/proc/self/ns/user")
	if err != nil {
		t.Skipf("no user namespaces: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		ns, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/user")
		exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
		if err == nil && ns != own && filepath.Base(exe) != "unshare" {
			break
		}
		if time.Now().After(deadline) {
			t.Skip("unprivileged user namespaces unavailable")
		}
	}
	g := grant{caps: true, capsBefore: "0000000000000000"}
	if now := procStatus(pid, "CapPrm"); now == g.capsBefore {
		t.Fatalf("the process in its own namespace shows no capabilities: %s", now)
	}
	if g.shownBy(pid) {
		t.Error("capabilities of its own user namespace counted as the file's")
	}
}

// A process that nothing holds may be over in no time, so a new image of it is
// acted on once the kernel has finished it. One that is held is waited for: a
// stop on its way to it must not be overtaken.
func TestNewImageOfARunningProcessIsNotWaitedFor(t *testing.T) {
	bin := compileC(t, "int main(void) { for (;;) { } }")
	cmd := exec.CommandContext(t.Context(), bin)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, in := currentSyscall(pid); !in && procStatus(pid, "State") != "" {
			if _, err := imageOf(pid, strconv.IntSize/8); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Skip("cannot read the image of a running child")
		}
	}
	for held, want := range map[bool]execResult{false: execOther, true: execPending} {
		r := releasedExec{tid: pid, pid: pid, held: held, abi: execABI{word: strconv.IntSize / 8}, deadline: time.Now().Add(time.Hour)}
		// Another image than the one it had.
		if got := r.result(); got != want {
			t.Errorf("held %v: result = %d, want %d", held, got, want)
		}
	}
}

// Processes that each start the next and end can outrun the looks for them. The
// log then holds what they ran, or says that it may not.
func TestForkChainAfterAFailedExecIsSaidToBeMissing(t *testing.T) {
	lookSetuidSudo(t)
	bin := compileC(t, cFailingExec+`
static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

int main(void) {
	char c;
	int done[2];
	pid_t first;
	setpgid(0, 0);
	fail_exec();
	if (pipe(done) != 0) {
		say("chain: pipe failed, errno %d\n", errno);
		return 2;
	}
	first = fork();
	if (first < 0)
		say("chain: the first fork failed, errno %d\n", errno);
	if (first == 0) {
		double end = now() + 1.5;
		/* Each process hands the count on to the next. */
		int failed = 0, last = 0;
		close(done[0]);
		while (now() < end) {
			pid_t p = fork();
			if (p > 0)
				_exit(0);
			if (p < 0) {
				failed++;
				last = errno;
			}
		}
		if (failed)
			say("chain: %d forks failed, the last with errno %d\n", failed, last);
		run("at-the-end-of-the-chain");
		_exit(0);
	}
	close(done[1]);
	while (read(done[0], &c, 1) > 0) {
	}
	return 0;
}
`)
	r := runUnderShell(t, bin)
	if !strings.Contains(r.output, "at-the-end-of-the-chain") {
		t.Fatalf("the command did not run: %q, outcome %+v, events:%s", r.output, r.outcome, r.dump())
	}
	// The chain goes on for longer than it is looked for.
	said := slices.ContainsFunc(r.events, func(e ExecEvent) bool { return e.Missed == stillUnfollowed })
	if !said && !r.ran("at-the-end-of-the-chain") {
		t.Errorf("neither recorded nor said to be missing:%s", r.dump())
	}
}

// A process that started and ended while nobody traced it cannot be recorded,
// and that there was one is said.
func TestProcessOverBeforeItIsLookedForIsSaid(t *testing.T) {
	su := lookSetuidSu(t)
	prev := releaseDetached
	// The tracer stands still, and so collects nothing, while the orphan runs.
	releaseDetached = func() { time.Sleep(500 * time.Millisecond) }
	t.Cleanup(func() { releaseDetached = prev })
	// A job of its own, so that nothing holds the shell after the failure.
	script := scriptFile(t, failingExec(su)+"( /bin/true & ); /bin/sleep 1")
	r := runTraced(t, exec.Command(bashPath(t), "--norc", "--noprofile", "-c", "set -m; "+bashPath(t)+" "+script+"; true"))
	if !slices.ContainsFunc(r.events, func(e ExecEvent) bool { return e.Missed == endedUntraced }) {
		t.Errorf("nothing says that a process was missed:%s", r.dump())
	}
}

func TestSessionEndsWithASummaryOfWhatWasLetGo(t *testing.T) {
	sudo, bash := lookSetuidSudo(t), bashPath(t)
	t.Run("one taken back and one not", func(t *testing.T) {
		script := scriptFile(t, failingExec(sudo)+"/usr/bin/sudo -V >/dev/null; /bin/echo last")
		r := runTraced(t, exec.Command(bash, "--norc", "--noprofile", script))
		want := "processes let go for a set-id program: 2, of which traced again: 1. Commands may be missing from this log"
		if len(r.events) == 0 || r.events[len(r.events)-1].Summary != want || len(summaries(r)) != 1 {
			t.Errorf("want %q as the last record:%s %q", want, r.dump(), summaries(r))
		}
	})
	t.Run("the session's shell replaced", func(t *testing.T) {
		r := runTraced(t, exec.Command(bash, "--norc", "--noprofile", "-c", "exec "+sudo+" -V"))
		want := "processes let go for a set-id program: 1, of which traced again: 0. Commands may be missing from this log"
		if got := summaries(r); !slices.Equal(got, []string{want}) {
			t.Errorf("summaries = %q", got)
		}
	})
	t.Run("nothing let go", func(t *testing.T) {
		r := runTraced(t, exec.Command(bash, "--norc", "--noprofile", "-c", "/bin/true; :"))
		if got := summaries(r); len(got) != 0 {
			t.Errorf("summaries = %q", got)
		}
	})
}
