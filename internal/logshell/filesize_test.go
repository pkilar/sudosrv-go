// SPDX-License-Identifier: Apache-2.0

package logshell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// The tests here lower the limit on file size in a process of their own. A hard
// limit cannot be raised again, and a soft one binds everything else the test
// process writes while it is lowered: the servers the tests run, and the test
// log that "go test" keeps of the files and variables a test reads.

func fileSizeLimit(t *testing.T) syscall.Rlimit {
	t.Helper()
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	return limit
}

// A soft limit on file size is the user's to set. It does not limit the record,
// and the shell still gets it.
func TestLoweredSoftFileSizeLimitDoesNotStopRecording(t *testing.T) {
	for _, mode := range []string{"pipe", "pty", "traced"} {
		t.Run(mode, func(t *testing.T) {
			out, dir, _ := runHelper(t, limitedRun{what: recordCase + mode, limit: 8192, soft: true, server: unreachableServer})
			if !strings.Contains(out, "exit=0 efbig=false after=8192\n") {
				t.Errorf("helper printed %q, want exit code 0, no EFBIG and the soft limit put back to 8192", out)
			}
			j := readSpool(t, dir)
			wantRecorded(t, j.output, "limit=16", "end-2")
			if len(j.alerts) != 0 || strings.Count(j.output, "a") < 20000 {
				t.Errorf("record is not whole: alerts %q, %d bytes", j.alerts, len(j.output))
			}
		})
	}
}

// The record is not limited on the way to the server either.
func TestServerStoresInputDespiteLoweredSoftLimit(t *testing.T) {
	addr, logDir := startSudosrv(t)
	script := "echo typed-input; #" + strings.Repeat("x", 6000)
	unavailable, ran, _ := runUnderLimit(t, limitedRun{limit: 4096, soft: true, server: addr, script: script})
	if unavailable || !ran {
		t.Fatalf("unavailable = %v, ran = %v", unavailable, ran)
	}
	if storedContaining(t, logDir, "typed-input") == "" {
		t.Error("the server does not hold the session's output")
	}
}

// A session whose record could not be closed under the limit is not begun.
func TestJournalIsNotStartedThatCouldNotBeClosed(t *testing.T) {
	out, dir, _ := runHelper(t, limitedRun{what: noRoomCase, limit: closingRoom, soft: true, server: unreachableServer})
	if !strings.Contains(out, "started=false\n") {
		t.Errorf("helper printed %q, want no journal started", out)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("left behind %q", left)
	}
}

const (
	fileSizeEnvLimit  = "LOGSH_TEST_FSIZE"
	fileSizeEnvSoft   = "LOGSH_TEST_FSIZE_SOFT"
	fileSizeEnvCase   = "LOGSH_TEST_FSIZE_CASE"
	fileSizeEnvScript = "LOGSH_TEST_FSIZE_SCRIPT"
	fileSizeEnvServer = "LOGSH_TEST_FSIZE_SERVER"
	fileSizeEnvSpool  = "LOGSH_TEST_FSIZE_SPOOL"
	fileSizeEnvRan    = "LOGSH_TEST_FSIZE_RAN"

	// The helper's cases other than a session without a terminal: a session of
	// the named kind whose shell writes more than the limit, and a journal
	// started with no room to close it.
	recordCase = "record-"
	noRoomCase = "no-room"
	// And a session whose spool fills once it has started: the limit given is
	// the room left after the accept.
	gapCase = "gap"
)

// TestFileSizeLimitHelperProcess is the process the limit is lowered in. It
// prints what the test that started it asserts on.
func TestFileSizeLimitHelperProcess(t *testing.T) {
	n, err := strconv.ParseUint(os.Getenv(fileSizeEnvLimit), 10, 64)
	if err != nil {
		t.Skip("helper for the file size limit tests")
	}
	limit := syscall.Rlimit{Cur: n, Max: n}
	if os.Getenv(fileSizeEnvSoft) != "" {
		limit.Max = fileSizeLimit(t).Max
	}
	lower := func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testConfig(os.Getenv(fileSizeEnvServer))
	cfg.Server.JournalDirectory = os.Getenv(fileSizeEnvSpool)
	// Alerts are not for the log of the machine the tests run on.
	captureAlerts(t, nil)

	switch what := os.Getenv(fileSizeEnvCase); {
	case what == gapCase:
		quicken(t)
		sink, err := OpenSink(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sink.Close() }()
		accept := testAccept(true)
		if _, err := sink.Start(t.Context(), accept); err != nil {
			t.Fatal(err)
		}
		rec := newRecorder(sink, cfg, time.Now(), "", accept)
		limit.Cur = uint64(4+proto.Size(accept)) + n
		lower()
		rec.check(rec.Stream("stdin", []byte(strings.Repeat("x", 4000))))
		err = rec.Exit(t.Context(), 0, "", false)
		fmt.Printf("exit_efbig=%v\n", errors.Is(err, syscall.EFBIG))

	case what == noRoomCase:
		sink, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sink.Close() }()
		lower()
		_, err = sink.Start(t.Context(), testAccept(true))
		fmt.Printf("started=%v\n", err == nil)

	case strings.HasPrefix(what, recordCase):
		cfg.FailClosed = true
		quicken(t)
		run := strings.TrimPrefix(what, recordCase)
		if run == "traced" {
			run = "pipe"
			cfg.CommandLog.Enabled = true
		}
		lower()
		// The shell reports its own limit, in blocks of 512 bytes, then writes
		// more than it to the terminal.
		outcome, _, err := runFailing(t, cfg, run, "echo limit=$(ulimit -f); head -c 20000 /dev/zero | tr '\\0' a; echo; echo end-$((1+1))")
		fmt.Printf("exit=%d efbig=%v after=%d\n", outcome.ExitCode, errors.Is(err, syscall.EFBIG), fileSizeLimit(t).Cur)

	default:
		cfg.FailClosed = true
		lower()
		std, in, out, errOut := noTerminal(t, false)
		readOut, readErr := out.collect(), errOut.collect()
		_ = in.peer.Close()
		script := "echo streamed-$((1+1)); : > " + os.Getenv(fileSizeEnvRan)
		if given := os.Getenv(fileSizeEnvScript); given != "" {
			script = ": > " + os.Getenv(fileSizeEnvRan) + "; " + given
		}
		_, err = RunNonInteractive(context.Background(), RunSpec{Config: cfg, Std: std, ShellPath: "/bin/sh",
			Invocation: Invocation{Name: "lsh", Args: []string{"-c", script}}})
		readOut()
		readErr()
		fmt.Printf("unavailable=%v\n", errors.Is(err, ErrRecordingUnavailable))
	}
}

// limitedRun is one run of the helper under a file size limit: a hard limit
// unless soft is set. With no case named it runs a session without a terminal,
// on the helper's own script unless one is given.
type limitedRun struct {
	what   string
	limit  int
	soft   bool
	server string
	script string
}

// runHelper returns what the helper printed, the journal directory it was
// given, and whether the script of its session ran.
func runHelper(t *testing.T, run limitedRun) (out, dir string, ran bool) {
	t.Helper()
	dir = t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFileSizeLimitHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0",
		fileSizeEnvLimit+"="+strconv.Itoa(run.limit), fileSizeEnvServer+"="+run.server,
		fileSizeEnvSpool+"="+dir, fileSizeEnvRan+"="+marker,
		fileSizeEnvCase+"="+run.what, fileSizeEnvScript+"="+run.script)
	if run.soft {
		cmd.Env = append(cmd.Env, fileSizeEnvSoft+"=1")
	}
	printed, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, printed)
	}
	_, statErr := os.Stat(marker)
	return string(printed), dir, statErr == nil
}

func runUnderLimit(t *testing.T, run limitedRun) (unavailable, ran bool, spool []string) {
	t.Helper()
	out, dir, ran := runHelper(t, run)
	spool, _ = filepath.Glob(filepath.Join(dir, "*"))
	return strings.Contains(out, "unavailable=true"), ran, spool
}

// A hard limit too small for a record is a failure to record from the start:
// the server is tried instead, and failing that fail_closed refuses.
func TestHardFileSizeLimitTooSmallForARecord(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		unavailable, ran, spool := runUnderLimit(t, limitedRun{limit: 1024, server: unreachableServer})
		if !unavailable || ran || len(spool) != 0 {
			t.Errorf("unavailable = %v, ran = %v, spool = %q", unavailable, ran, spool)
		}
	})
	t.Run("streamed", func(t *testing.T) {
		addr, logDir := startSudosrv(t)
		unavailable, ran, spool := runUnderLimit(t, limitedRun{limit: 1024, server: addr})
		if unavailable || !ran || len(spool) != 0 {
			t.Errorf("unavailable = %v, ran = %v, spool = %q", unavailable, ran, spool)
		}
		if storedContaining(t, logDir, "streamed-2") == "" {
			t.Error("the server does not hold the session's output")
		}
	})
}
