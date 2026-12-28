// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_window_test.go
package logshell

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// What a shell runs between a failed exec of a setuid program and the tracer
// attaching again is what the command log can miss. The shell is held for that
// time by a SIGSTOP, so these pin when the hold is there and when it is not.
func TestCommandsBeforeTheTracerAttachesAgain(t *testing.T) {
	su, bash := lookSetuidSu(t), bashPath(t)
	const atOnce, later = "run-at-once", "run-later"
	for name, tc := range map[string]struct {
		jobControl, continued bool
		// seen: what the shell ran at once is in the command log.
		seen bool
	}{
		"the shell is held":                        {seen: true},
		"another process of the user continues it": {continued: true},
		"a job in a process group of its own":      {jobControl: true},
	} {
		t.Run(name, func(t *testing.T) {
			// Longer than the shell needs to run what comes next, if it can.
			prev := releaseDetached
			releaseDetached = func() { time.Sleep(time.Second) }
			t.Cleanup(func() { releaseDetached = prev })

			dir := t.TempDir()
			pidFile, doneFile := filepath.Join(dir, "pid"), filepath.Join(dir, "done")
			script := scriptFile(t, "echo $$ > "+pidFile+"; "+failingExec(su)+
				"/bin/true "+atOnce+"; : > "+doneFile+"; /bin/sleep 2; /bin/true "+later)
			cmd := exec.Command(bash, script)
			if tc.jobControl {
				cmd = exec.Command(bash, "-c", "set -m; "+bash+" "+script+"; :")
			}

			finished := make(chan struct{})
			var sender sync.WaitGroup
			if tc.continued {
				sender.Go(func() { continueUntil(pidFile, doneFile, finished) })
			}
			run := runTraced(t, cmd)
			close(finished)
			sender.Wait()

			if run.outcome.ExitCode != 0 || len(run.failed()) != 1 {
				t.Fatalf("exit %d, failed execs %+v: %s", run.outcome.ExitCode, run.failed(), run.output)
			}
			// Only a process found still held is known to have run nothing.
			if got := run.failed()[0].Missed; (got == "") != (tc.seen) {
				t.Errorf("the record of the failed exec says %q may be missing", got)
			}
			if !run.ran(later) {
				t.Errorf("tracing did not resume: %+v", run.events)
			}
			if got := run.ran(atOnce); got != tc.seen {
				t.Errorf("what ran at once is recorded: %v, want %v: %+v", got, tc.seen, run.events)
			}
		})
	}
}

// continueUntil sends SIGCONT to the process named in pidFile, as any process of
// its user may, until it has written doneFile.
func continueUntil(pidFile, doneFile string, finished <-chan struct{}) {
	pid := 0
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-finished:
			return
		case <-tick.C:
		}
		if _, err := os.Stat(doneFile); err == nil {
			return
		}
		if pid == 0 {
			b, _ := os.ReadFile(pidFile)
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			continue
		}
		_ = unix.Kill(pid, unix.SIGCONT)
	}
}
