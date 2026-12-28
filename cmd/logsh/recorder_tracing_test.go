// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sudosrv/internal/logshell"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	recorderSpoolEnv  = "LOGSH_TEST_RECORDER_SPOOL"
	recorderServerEnv = "LOGSH_TEST_RECORDER_SERVER"
	recorderArgvEnv   = "LOGSH_TEST_RECORDER_ARGV0"
)

// TestRecorderHelper is a recording logsh, as either entry point starts one.
// The command comes from SSH_ORIGINAL_COMMAND.
func TestRecorderHelper(t *testing.T) {
	spool := os.Getenv(recorderSpoolEnv)
	if spool == "" {
		t.Skip("helper process")
	}
	cfg := logshell.DefaultConfig()
	cfg.RecordUsers = []string{strconv.Itoa(os.Getuid())}
	cfg.Server.JournalDirectory = spool
	cfg.Server.LogServers = []string{os.Getenv(recorderServerEnv)}
	cfg.ForceCommand.Shell = "/bin/sh"
	argv := []string{os.Getenv(recorderArgvEnv)}
	if argv[0] != "/usr/sbin/"+logshell.EntryName {
		argv = append(argv, "-c", os.Getenv("SSH_ORIGINAL_COMMAND"))
	}
	os.Exit(run(logshell.ParseInvocation(argv), func() (*logshell.Config, error) { return cfg, nil },
		logshell.FallbackConfig()))
}

// recorder is a running recorded session.
type recorder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
}

// recorderCommand starts a recording logsh that runs script, through argv0.
func recorderCommand(t *testing.T, argv0, script string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRecorderHelper$")
	cmd.Env = append(os.Environ(), recorderSpoolEnv+"="+t.TempDir(), recorderArgvEnv+"="+argv0,
		recorderServerEnv+"="+refusingServer(t, &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "no"}}),
		"SSH_ORIGINAL_COMMAND="+script, "SSH_USER_AUTH=", "SSH_CONNECTION=", "GORACE=atexit_sleep_ms=0")
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// startRecorder runs script in a recorded session on pipes.
func startRecorder(t *testing.T, argv0, script string) recorder {
	t.Helper()
	cmd := recorderCommand(t, argv0, script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return recorder{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
}

// line returns the next line the session prints that starts with prefix.
func (r recorder) line(t *testing.T, prefix string) string {
	t.Helper()
	for {
		line, err := r.out.ReadString('\n')
		if rest, found := strings.CutPrefix(line, prefix); found {
			return strings.TrimSpace(rest)
		}
		if err != nil {
			t.Fatalf("the session ended without printing %q: %v", prefix, err)
		}
	}
}

// seize attaches to pid as a tracer without stopping it, and lets go again.
func seize(pid int) error {
	result := make(chan error)
	go func() {
		// A tracer is a thread, and one that exits detaches: the lock is never
		// released, so this thread ends with the goroutine.
		runtime.LockOSThread()
		result <- unix.PtraceSeize(pid)
	}()
	return <-result
}

// The person recorded runs as the same user as the recorder, so the kernel is
// told to let no such process trace it or read its memory and environment.
func TestRecorderCannotBeTracedByTheRecordedUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may trace any process")
	}
	// The session's own view, then the recorder's pid for a tracer outside it.
	const script = `for f in environ mem exe; do
  if { [ $f = exe ] && readlink /proc/$PPID/exe || head -c0 /proc/$PPID/$f; } >/dev/null 2>&1
  then echo "open $f"; fi
done
echo "recorder $PPID"
if head -c0 /proc/$$/environ 2>/dev/null; then echo "own readable"; else echo "own closed"; fi
read done_
echo end`
	for _, entry := range entryPoints {
		t.Run(entry.name, func(t *testing.T) {
			r := startRecorder(t, entry.argv0, script)
			var opened []string
			var pid string
			for pid == "" {
				line, err := r.out.ReadString('\n')
				if f, ok := strings.CutPrefix(line, "open "); ok {
					opened = append(opened, strings.TrimSpace(f))
				}
				if p, ok := strings.CutPrefix(line, "recorder "); ok {
					pid = strings.TrimSpace(p)
				}
				if err != nil {
					t.Fatalf("the session ended early: %v", err)
				}
			}
			if pid != strconv.Itoa(r.cmd.Process.Pid) {
				t.Fatalf("the session's parent is %s, not the recorder %d", pid, r.cmd.Process.Pid)
			}
			if len(opened) != 0 {
				t.Errorf("the session could open the recorder's %v", opened)
			}
			// What the session runs is as traceable as it ever was.
			if own := r.line(t, "own "); own != "readable" {
				t.Errorf("the session's own shell is %s to itself", own)
			}
			if err := seize(r.cmd.Process.Pid); !errors.Is(err, syscall.EPERM) {
				t.Errorf("seizing the recorder = %v, want EPERM", err)
			}
			if _, err := os.ReadFile("/proc/" + pid + "/environ"); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("reading the recorder's environment = %v, want permission denied", err)
			}
			if _, err := io.WriteString(r.stdin, "go\n"); err != nil {
				t.Fatal(err)
			}
			r.line(t, "end")
		})
	}
}

// Nothing stops the recorded user from killing their recorder. What the client
// sees and types ends with it: the terminal is hung up or the pipes close, even
// for a command that ignores the hangup.
func TestKillingTheRecorderEndsWhatTheUserCanReach(t *testing.T) {
	for _, terminal := range []bool{true, false} {
		for name, trap := range map[string]string{"hangup honoured": "", "hangup ignored": "trap '' HUP; "} {
			t.Run(map[bool]string{true: "terminal/", false: "pipes/"}[terminal]+name, func(t *testing.T) {
				marker := filepath.Join(t.TempDir(), "read")
				// read fails once nothing can reach the session.
				script := trap + "echo \"shell $$\"; read line; echo $? > '" + marker + "'"
				var r recorder
				if terminal {
					r = startRecorderOnTerminal(t, script)
				} else {
					r = startRecorder(t, "/usr/sbin/lsh", script)
				}
				shell, err := strconv.Atoi(r.line(t, "shell "))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = syscall.Kill(shell, syscall.SIGKILL) })
				if err := r.cmd.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				awaitExit(t, shell)

				got, err := os.ReadFile(marker)
				switch {
				case err == nil:
					if strings.TrimSpace(string(got)) == "0" {
						t.Error("the command still read the user's input after the recorder was killed")
					}
				case !errors.Is(err, fs.ErrNotExist) || !terminal || trap != "":
					// Only a shell the hangup killed leaves no marker.
					t.Errorf("reading the marker: %v", err)
				}
			})
		}
	}
}

// startRecorderOnTerminal is startRecorder for an interactive session, whose
// streams are a terminal of the test's.
func startRecorderOnTerminal(t *testing.T, script string) recorder {
	t.Helper()
	outer, err := logshell.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outer.Close() })
	slave, err := outer.OpenSlave()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	cmd := recorderCommand(t, "/usr/sbin/lsh", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return recorder{cmd: cmd, out: bufio.NewReader(outer.Master)}
}

// awaitExit waits until pid has exited, reaped or not.
func awaitExit(t *testing.T, pid int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) || strings.Contains(string(stat), ") Z ") {
			return
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatalf("the session's shell %d is still running", pid)
		}
	}
}

// The expiry supervisor is logsh executed again, which makes a process
// traceable once more until it says otherwise.
func TestExpirySupervisorCannotBeTraced(t *testing.T) {
	if os.Getenv(recorderArgvEnv) == "supervisor" {
		runAdmin(logshell.ParseInvocation([]string{logshell.AdminName, logshell.ExpirySupervisorArg}))
		dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		os.Stdout.WriteString("dumpable=" + strconv.Itoa(dumpable) + "\n")
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), recorderArgvEnv+"=supervisor", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dumpable=0\n") {
		t.Errorf("after starting the supervisor: %v\n%s", err, out)
	}
}
