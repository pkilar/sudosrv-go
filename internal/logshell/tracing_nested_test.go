// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/tracing_nested_test.go
//go:build linux

package logshell

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	hardenedRecorderEnv = "LOGSH_TEST_HARDENED_RECORDER"
	hardenedUserNSEnv   = "LOGSH_TEST_HARDENED_USERNS"
	hardenedTracerEnv   = "LOGSH_TEST_HARDENED_TRACER"
)

// TestHardenedRecorderHelper is the "recorder" of TestNestedHelperProcess after
// it has denied tracing, as cmd/logsh does.
func TestHardenedRecorderHelper(t *testing.T) {
	if os.Getenv(hardenedRecorderEnv) == "" {
		t.Skip("helper process only")
	}
	if err := DenyTracing(); err != nil {
		t.Fatal(err)
	}
	TestNestedHelperProcess(t)
}

func detectUnderHardenedRecorder(t *testing.T) detection {
	t.Helper()
	return detectUnder(t, testBinary(t), []string{"-test.run=^TestHardenedRecorderHelper$"},
		hardenedRecorderEnv+"=1", nestedRoleEnv+"=recorder")
}

// A recorder that denies tracing also keeps its binary from being identified by
// a logsh of the same user without CAP_SYS_PTRACE. That logsh cannot verify the
// recorder, so it records the session itself: more is kept, never less.
func TestUnprivilegedLogshRecordsInsideARecorderItCannotInspect(t *testing.T) {
	skipIfAlreadyNested(t)
	if os.Geteuid() == 0 {
		t.Skip("root may inspect any process")
	}
	if got, want := detectUnderHardenedRecorder(t), (detection{Kind: NestedNone, Submit: "current"}); got != want {
		t.Errorf("detection = %+v, want %+v", got, want)
	}
}

// Denying tracing is about who may trace the recorder: it goes on tracing what
// it starts, the command log included.
func TestRecorderThatDeniesTracingStillTracesItsSession(t *testing.T) {
	if os.Getenv(hardenedTracerEnv) != "" {
		if err := DenyTracing(); err != nil {
			t.Fatal(err)
		}
		t.Run("every exec", TestCommandLogRecordsEveryExec)
		t.Run("a background child", TestTracedSessionDetachesBackgroundChild)
		t.Run("a setuid program", TestTracedSessionKeepsSetuidProgramsWorking)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBinary(t), "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), hardenedTracerEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("traced sessions in a process that denies tracing: %v\n%s", err, out)
	}
}

// Root, the forced-command case, still verifies the recorder it runs inside.
func TestRootLogshStillRecognisesARecorderThatDeniesTracing(t *testing.T) {
	skipIfAlreadyNested(t)
	if os.Geteuid() != 0 {
		// Run again as root of a user namespace, which has the capability there.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, testBinary(t), "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), hardenedUserNSEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out := filepath.Join(t.TempDir(), "out")
		f, err := os.Create(out)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		cmd.Stdout, cmd.Stderr = f, f
		if err := cmd.Start(); err != nil {
			t.Skipf("user namespaces are unavailable: %v", err)
		}
		err = cmd.Wait()
		report, readErr := os.ReadFile(out)
		if err != nil || readErr != nil || !strings.Contains(string(report), "--- PASS") {
			t.Fatalf("in user namespace: %v %v\n%s", err, readErr, report)
		}
		return
	}
	got := detectUnderHardenedRecorder(t)
	want := detection{Kind: NestedLogsh, Session: "helper-session", Submit: "current"}
	if got != want {
		t.Errorf("detection as root = %+v, want %+v", got, want)
	}
}
