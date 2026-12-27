package storage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"golang.org/x/sys/unix"
)

const recordLockEnv = "SUDOSRV_TEST_RECORD_LOCK"

// TestRecordLockProcess is not a test: run as a child process it behaves like C
// sudo_logsrvd, taking the lockf(3) record lock on the file named by the
// environment, reporting the outcome, and holding it until stdin closes.
func TestRecordLockProcess(t *testing.T) {
	path := os.Getenv(recordLockEnv)
	if path == "" {
		t.Skip("helper process")
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	switch err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lock); {
	case err == nil:
		fmt.Println("locked")
	case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EACCES):
		fmt.Println("busy")
	default:
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// startRecordLocker runs the helper against path and returns what it reported
// and a function that ends it.
func startRecordLocker(t *testing.T, path string) (outcome string, stop func()) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRecordLockProcess$")
	// Without atexit_sleep_ms a -race child lingers for a second on exit.
	cmd.Env = append(os.Environ(), recordLockEnv+"="+path, "GORACE=atexit_sleep_ms=0")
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
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = stdin.Close()
		// The child's exit is all that matters: it drops the lock.
		_, _ = io.Copy(io.Discard, stdout)
		if err := cmd.Wait(); err != nil {
			t.Errorf("record lock helper: %v", err)
		}
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		stop()
		t.Fatalf("record lock helper reported nothing: %v", err)
	}
	return strings.TrimSpace(line), stop
}

// The other writer of an iolog tree is C sudo_logsrvd, which locks timing with
// lockf(3). The two locks have to exclude each other in both directions.
func TestTimingLockExcludesAnotherProcessUsingLockf(t *testing.T) {
	t.Parallel()

	t.Run("its lock keeps a restart out", func(t *testing.T) {
		t.Parallel()
		cfg := securityConfig(t.TempDir())
		s := interrupted(t, cfg)
		outcome, stop := startRecordLocker(t, filepath.Join(s.sessionDir, fileTiming))
		defer stop()
		if outcome != "locked" {
			t.Fatalf("helper: %q, want locked", outcome)
		}
		err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvSec: 2})
		if !errors.Is(err, errSessionBusy) {
			t.Errorf("err = %v, want errSessionBusy", err)
		}
		stop()
		mustResume(t, cfg, s.LogID())
	})

	t.Run("our lock keeps it out", func(t *testing.T) {
		t.Parallel()
		cfg := securityConfig(t.TempDir())
		original := interrupted(t, cfg)
		for name, s := range map[string]*Session{
			"new":       recording(t, cfg),
			"restarted": mustResume(t, cfg, original.LogID()),
		} {
			timing := filepath.Join(s.sessionDir, fileTiming)
			outcome, stop := startRecordLocker(t, timing)
			stop()
			if outcome != "busy" {
				t.Errorf("%s session: helper %q while the writer is open, want busy", name, outcome)
			}
			// Reading the file back must not drop the writer's lock.
			_ = mustRead(t, timing)
			outcome, stop = startRecordLocker(t, timing)
			stop()
			if outcome != "busy" {
				t.Errorf("%s session: helper %q after the file was read, want busy", name, outcome)
			}
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			outcome, stop = startRecordLocker(t, timing)
			stop()
			if outcome != "locked" {
				t.Errorf("%s session: helper %q after Close, want locked", name, outcome)
			}
		}
	})
}
