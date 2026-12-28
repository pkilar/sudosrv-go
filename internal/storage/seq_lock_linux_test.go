// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/seq_lock_linux_test.go

package storage

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const (
	seqLockHolderEnv = "SUDOSRV_TEST_SEQ_LOCK_HOLDER"
	seqLockProbeEnv  = "SUDOSRV_TEST_SEQ_LOCK_PROBE"
)

// recordLock takes the POSIX record lock on the whole of f that lockf(3) takes,
// which is how sudo_logsrvd locks the sequence file.
func recordLock(f *os.File, cmd int) error {
	return syscall.FcntlFlock(f.Fd(), cmd, &syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart})
}

// seqLockChild runs this test again in another process, with env set to path.
func seqLockChild(t *testing.T, env, path string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), env+"="+path)
	cmd.Stderr = os.Stderr
	return cmd
}

// The sequence file must be locked against a process that uses lockf, as
// sudo_logsrvd does; flock(2) locks do not exclude those.
func TestSequenceAllocationWaitsForLockfHolderInAnotherProcess(t *testing.T) {
	if path := os.Getenv(seqLockHolderEnv); path != "" {
		holdSeqRecordLock(path)
	}

	cfg := securityConfig(t.TempDir())
	path := filepath.Join(cfg.LogDirectory, "seq")
	if err := os.WriteFile(path, []byte("000001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := seqLockChild(t, seqLockHolderEnv, path)
	release, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = release.Close()
			_ = child.Wait()
		}
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "locked\n" {
		t.Fatalf("lock holder said %q, %v", line, err)
	}

	var got string
	done := make(chan error, 1)
	go func() {
		seq, err := getNextSeq(cfg.LogDirectory, cfg)
		got = seq
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("allocated %q while another process held the lock (err=%v)", got, err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := release.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting after the lock was released")
	}
	waited = true
	if err := child.Wait(); err != nil {
		t.Errorf("lock holder: %v", err)
	}
	// The holder wrote 000007 before it let go.
	if got != "00/00/08" {
		t.Errorf("allocated %q, want 00/00/08", got)
	}
}

// holdSeqRecordLock is the other process: it locks path, waits until its input
// is closed, writes its number and exits.
func holdSeqRecordLock(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err == nil {
		err = recordLock(f, syscall.F_SETLKW)
	}
	if err == nil {
		fmt.Println("locked")
		_, err = io.Copy(io.Discard, os.Stdin)
	}
	if err == nil {
		_, err = f.WriteAt([]byte("000007\n"), 0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// And the other way round: while this server holds its lock, lockf in another
// process does not get one.
func TestSequenceLockExcludesLockfInAnotherProcess(t *testing.T) {
	if path := os.Getenv(seqLockProbeEnv); path != "" {
		probeSeqRecordLock(path)
	}

	path := filepath.Join(t.TempDir(), "seq")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := lockExclusiveWait(f); err != nil {
		t.Fatal(err)
	}
	out, err := seqLockChild(t, seqLockProbeEnv, path).Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "excluded\n" {
		t.Errorf("the other process got %q, want excluded", out)
	}
}

func probeSeqRecordLock(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := recordLock(f, syscall.F_SETLK); err != nil {
		fmt.Println("excluded")
	} else {
		fmt.Println("locked")
	}
	os.Exit(0)
}
