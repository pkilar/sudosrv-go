// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_setuid_test.go
package logshell

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// privilegedProbe returns a command that succeeds only if the kernel granted a
// setuid or setgid program its privilege: chage reads /etc/shadow to report on
// the caller's own account. It changes nothing and asks for no password.
func privilegedProbe(t *testing.T) []string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root keeps privilege under a tracer, so there is nothing to lose")
	}
	me, err := user.Current()
	if err != nil {
		t.Skipf("current user: %v", err)
	}
	chage, err := exec.LookPath("chage")
	if err != nil {
		t.Skip("chage is not installed, and an unprivileged test cannot make a setuid program of its own")
	}
	if privilegeOf(chage) == "" {
		t.Skipf("%s grants no privilege here", chage)
	}
	argv := []string{chage, "-l", me.Username}
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Skipf("%v fails even untraced (no_new_privs? no shadow entry?): %v: %s", argv, err, out)
	}
	return argv
}

// resolved is the file behind path, which is what a record names as the program
// run: PATH may lead to it through a link, such as /usr/sbin where that is one
// to bin.
func resolved(t *testing.T, path string) string {
	t.Helper()
	exe, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

type tracedRun struct {
	outcome Outcome
	output  string
	events  []ExecEvent
	hooked  int
}

// unfollowed returns the events for programs the tracer let go of.
func (r tracedRun) unfollowed() []ExecEvent {
	return slices.DeleteFunc(slices.Clone(r.events), func(e ExecEvent) bool { return e.Unfollowed == "" })
}

func (r tracedRun) ran(arg string) bool {
	return slices.ContainsFunc(r.events, func(e ExecEvent) bool { return slices.Contains(e.Argv, arg) })
}

func runTraced(t *testing.T, cmd *exec.Cmd) tracedRun {
	t.Helper()
	return runTracedSetID(t, SetIDRelease, cmd)
}

// runTracedSetID is runTraced under a value of command_log_setid.
func runTracedSetID(t *testing.T, setid string, cmd *exec.Cmd, hooks ...childStartHooks) tracedRun {
	t.Helper()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	var mu sync.Mutex
	var run tracedRun
	child, err := startTraced(cmd, setid, func(e ExecEvent) {
		mu.Lock()
		defer mu.Unlock()
		run.events = append(run.events, e)
	}, append(hooks, childStartHooks{exiting: func(*exec.Cmd) { run.hooked++ }})...)
	if err != nil {
		t.Skipf("exec tracing unavailable: %v", err)
	}
	run.outcome = child.Wait()
	// The tracer has reaped the process: this only drains the pipes, and
	// reports that there is no child left.
	_ = cmd.Wait()
	run.output = out.String()
	return run
}

const helperEnv = "LOGSH_TEST_EXEC_HELPER"

// TestExecHelper is not a test: it is a program that is not a shell, started by
// the tests below, which replaces itself with or spawns the program it is given.
func TestExecHelper(t *testing.T) {
	mode := os.Getenv(helperEnv)
	if mode == "" {
		return
	}
	argv := strings.Split(os.Getenv(helperEnv+"_ARGV"), "\x1f")
	if mode == "replace" {
		err := syscall.Exec(argv[0], argv, os.Environ())
		t.Fatalf("exec: %v", err)
	}
	if mode == "replace-thread" {
		t.Fatalf("exec: %v", execFromSecondThread(argv))
	}
	if failing, ok := strings.CutPrefix(mode, "fail-then-run"); ok {
		// Too big an environment fails the exec and leaves the process as it
		// was.
		big := []string{"BIG=" + strings.Repeat("a", 200<<10)}
		var err error
		if failing == "-thread" {
			err = onSecondThread(func() error { return syscall.Exec(argv[0], argv, big) })
		} else {
			err = syscall.Exec(argv[0], argv, big)
		}
		if !errors.Is(err, syscall.E2BIG) {
			t.Fatalf("exec: %v, want E2BIG", err)
		}
		if err := exec.Command("/bin/true", "after-the-failure").Run(); err != nil {
			t.Fatalf("run: %v", err)
		}
		return
	}
	c := exec.Command(argv[0], argv[1:]...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		t.Fatalf("run: %v", err)
	}
}

// execFromSecondThread execs from a thread other than the process's first.
func execFromSecondThread(argv []string) error {
	return onSecondThread(func() error { return syscall.Exec(argv[0], argv, os.Environ()) })
}

// onSecondThread runs f on a thread other than the process's first.
func onSecondThread(f func() error) error {
	runtime.LockOSThread() // so that another goroutine gets another thread
	if syscall.Gettid() != os.Getpid() {
		return f()
	}
	done := make(chan error)
	go func() { done <- onSecondThread(f) }()
	return <-done
}

func helperCommand(mode string, argv []string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelper$")
	cmd.Env = append(os.Environ(), helperEnv+"="+mode, helperEnv+"_ARGV="+strings.Join(argv, "\x1f"))
	return cmd
}

// sudo and su must keep working in a session whose commands are logged, however
// they are started.
func TestTracedSessionKeepsSetuidProgramsWorking(t *testing.T) {
	probe := privilegedProbe(t)
	chage := probe[0]
	line := strings.Join(probe, " ")
	script := filepath.Join(t.TempDir(), "s.sh")
	writeFileMode(t, script, line+"\n", 0o644)
	link := filepath.Join(t.TempDir(), "innocent")
	if err := os.Symlink(chage, link); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		script string
		// replaced: the session's own shell became the setuid program.
		replaced bool
	}{
		"child of the shell":      {script: line + "; /bin/echo AFTER"},
		"shell replaces itself":   {script: "exec " + line, replaced: true},
		"single command":          {script: line, replaced: false},
		"through env":             {script: "env " + line + "; /bin/echo AFTER"},
		"env after env":           {script: "exec env nice " + line, replaced: true},
		"through nohup":           {script: "nohup " + line + "; /bin/echo AFTER"},
		"through xargs":           {script: "echo | xargs " + line + "; /bin/echo AFTER"},
		"in a subshell pipeline":  {script: "(exec " + line + ") | cat; /bin/echo AFTER"},
		"from a script":           {script: "/bin/sh " + script + "; /bin/echo AFTER"},
		"through a symbolic link": {script: link + " -l " + probe[2] + "; /bin/echo AFTER"},
		"by relative path":        {script: "cd " + filepath.Dir(chage) + " && ./chage -l " + probe[2] + "; /bin/echo AFTER"},
		"found along PATH":        {script: "PATH=/nonexistent:" + filepath.Dir(chage) + "; chage -l " + probe[2] + "; /bin/echo AFTER"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", "set -e; "+tc.script)
			cmd.Env = append(os.Environ(), "LC_ALL=C")
			cmd.Dir = t.TempDir()
			run := runTraced(t, cmd)
			if run.outcome.ExitCode != 0 || !strings.Contains(run.output, "Last password change") {
				t.Fatalf("the program ran without its privilege: exit %d, output %q", run.outcome.ExitCode, run.output)
			}
			released := run.unfollowed()
			if len(released) != 1 || released[0].Exe != resolved(t, chage) || !slices.Contains(released[0].Argv, "-l") {
				t.Fatalf("want one record of %s run unfollowed, got %+v", chage, released)
			}
			if run.hooked != 1 {
				t.Errorf("the before-reap hook ran %d times, want 1", run.hooked)
			}
			if strings.Contains(tc.script, "AFTER") && !run.ran("AFTER") {
				t.Errorf("tracing stopped after the setuid program: %+v", run.events)
			}
			// A shell such as dash replaces itself with a lone command.
			if tc.replaced && !strings.Contains(released[0].Unfollowed, "command log ends here") {
				t.Errorf("the record does not say the command log ends: %q", released[0].Unfollowed)
			}
		})
	}

	t.Run("spawned by a program that is not a shell", func(t *testing.T) {
		cmd := helperCommand("spawn", probe)
		run := runTraced(t, cmd)
		if run.outcome.ExitCode != 0 || len(run.unfollowed()) != 1 {
			t.Fatalf("exit %d, unfollowed %+v, output %q", run.outcome.ExitCode, run.unfollowed(), run.output)
		}
	})

	// The documented gap: what is not stopped at system calls cannot be released
	// in time. It must at least say what happened.
	t.Run("a program that is not a shell replaces itself", func(t *testing.T) {
		// Started by the shell, so that its own exec is seen and it is
		// resumed without system call stops.
		helper := helperCommand("replace", probe)
		cmd := exec.Command("/bin/sh", "-c", "'"+os.Args[0]+"' '-test.run=^TestExecHelper$'; echo rc=$?")
		cmd.Env = helper.Env
		run := runTraced(t, cmd)
		// The host gives the program its privilege, or privilegedProbe would
		// have skipped, so keeping it here means the tracer let go where it
		// does not.
		if strings.Contains(run.output, "Last password change") {
			t.Fatalf("the program kept its privilege: %+v", run.events)
		}
		if len(run.unfollowed()) != 0 {
			t.Fatalf("released and yet unprivileged: %+v", run.unfollowed())
		}
		if !slices.ContainsFunc(run.events, func(e ExecEvent) bool { return e.Unprivileged != "" }) {
			t.Errorf("no record says the program lost its privilege: %+v", run.events)
		}
	})

	// A thread that is not the first one takes over the process id when it
	// execs, so the session's own process is the one released.
	t.Run("a thread of the session process execs", func(t *testing.T) {
		run := runTraced(t, helperCommand("replace-thread", probe))
		released := run.unfollowed()
		if run.outcome.ExitCode != 0 || len(released) != 1 {
			t.Fatalf("exit %d, unfollowed %+v, output %q", run.outcome.ExitCode, released, run.output)
		}
		if run.hooked != 1 {
			t.Errorf("the before-reap hook ran %d times, want 1", run.hooked)
		}
		if !strings.Contains(released[0].Unfollowed, "command log ends here") {
			t.Errorf("the record does not say the command log ends: %q", released[0].Unfollowed)
		}
	})

	// The exit status of a released session is still the session's.
	t.Run("exit status", func(t *testing.T) {
		argv := []string{chage, "-l", "no-such-user-here"}
		plain := exec.Command(argv[0], argv[1:]...)
		_ = plain.Run()
		run := runTraced(t, exec.Command("/bin/sh", "-c", "exec "+strings.Join(argv, " ")))
		if want := plain.ProcessState.ExitCode(); run.outcome.ExitCode != want {
			t.Errorf("exit status %d, want %d; output %q", run.outcome.ExitCode, want, run.output)
		}
	})
}

// Only a program that gains privilege is released: anything else would be a way
// to run unlogged.
func TestOnlyProgramsGrantingPrivilegeAreReleased(t *testing.T) {
	dir := t.TempDir()
	own := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		writeFileMode(t, path, content, mode)
		return path
	}
	for name, path := range map[string]string{
		"ordinary program":    "/bin/sh",
		"own setuid file":     own("suid", "\x7fELF", 0o755|os.ModeSetuid),
		"own setgid file":     own("sgid", "\x7fELF", 0o755|os.ModeSetgid),
		"script with the bit": own("script", "#!/bin/sh\n", 0o755|os.ModeSetuid),
		"not executable":      own("noexec", "\x7fELF", 0o600|os.ModeSetuid),
		"directory":           dir,
		"missing":             filepath.Join(dir, "absent"),
	} {
		if got := privilegeOf(path); got != "" {
			t.Errorf("%s: privilegeOf = %q, want none", name, got)
		}
	}
	// The temporary directory is often mounted nosuid, which hides the bits, so
	// ownership is also checked apart from any file.
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	mine := append(groups, os.Getegid())
	other := 1
	for slices.Contains(mine, other) {
		other++
	}
	const setuid, setgid = syscall.S_ISUID | 0o755, syscall.S_ISGID | 0o755
	for name, tc := range map[string]struct {
		mode     uint32
		uid, gid int
		want     string
	}{
		"setuid to another user":   {setuid, os.Geteuid() + 1, os.Getegid(), "setuid"},
		"setuid to oneself":        {setuid, os.Geteuid(), other, ""},
		"setgid to another group":  {setgid, os.Geteuid(), other, "setgid"},
		"setgid, not group exec":   {syscall.S_ISGID | 0o745, os.Geteuid(), other, ""},
		"setgid to the own group":  {setgid, os.Geteuid(), os.Getegid(), ""},
		"no bits, somebody else's": {0o755, os.Geteuid() + 1, other, ""},
	} {
		if got := setIDPrivilege(tc.mode, tc.uid, tc.gid); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for _, gid := range mine {
		if got := setIDPrivilege(setgid, os.Geteuid(), gid); got != "" {
			t.Errorf("setgid to group %d, which this process has: %q", gid, got)
		}
	}
	for _, exe := range []string{"/bin/dash", "/usr/bin/bash", "/usr/bin/env", "/usr/bin/nohup (deleted)"} {
		if !isLauncher(exe) {
			t.Errorf("isLauncher(%q) = false", exe)
		}
	}
	if isLauncher("/usr/bin/find") {
		t.Error("find is stopped at every system call")
	}
}
