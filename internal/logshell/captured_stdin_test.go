// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/captured_stdin_test.go
package logshell

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// sessionEnd bounds how long a session whose child has exited may take to
// return. It is a failure bound, not a delay: a passing test never waits it out.
const sessionEnd = 20 * time.Second

type sessionResult struct {
	outcome Outcome
	err     error
}

// startSession runs a session with no terminal in the background. release is
// called if it does not end in time, so the failure is reported rather than
// leaving a goroutine behind.
func startSession(t *testing.T, spec RunSpec, release func()) func() sessionResult {
	t.Helper()
	done := make(chan sessionResult, 1)
	go func() {
		outcome, err := RunNonInteractive(t.Context(), spec)
		done <- sessionResult{outcome, err}
	}()
	return func() sessionResult {
		t.Helper()
		select {
		case r := <-done:
			return r
		case <-time.After(sessionEnd):
			release()
			<-done
			t.Fatal("the session did not end after its child exited")
			return sessionResult{}
		}
	}
}

func shellSpec(cfg *Config, std StdIO, script string) RunSpec {
	return RunSpec{
		Config:     cfg,
		Invocation: Invocation{Name: "lsh", Args: []string{"-c", script}},
		ShellPath:  "/bin/sh",
		Std:        std,
	}
}

func TestCapturedStdinDoesNotHoldTheSessionOpen(t *testing.T) {
	stdinKinds := map[string]func(t *testing.T) (session, client *os.File){
		"pipe": func(t *testing.T) (*os.File, *os.File) {
			r, w := pipes(t)
			return r, w
		},
		"socket": socketPair,
		"terminal master": func(t *testing.T) (*os.File, *os.File) {
			// A character device that stays silent and never reaches EOF.
			pty, err := OpenPTY()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pty.Close() })
			slave, err := pty.OpenSlave()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = slave.Close() })
			return pty.Master, slave
		},
	}
	for kind, open := range stdinKinds {
		for _, expiry := range []bool{false, true} {
			t.Run(kind+"/expiry="+strconv.FormatBool(expiry), func(t *testing.T) {
				srv := newStreamServer(t)
				session, client := open(t)
				spec := shellSpec(streamConfig(srv.addr),
					StdIO{In: session, Out: devNull(t), Err: devNull(t)}, "exit 7")
				if expiry {
					spec.ExpiryDeadline = time.Now().Add(time.Hour)
				}
				r := startSession(t, spec, func() { _ = client.Close() })()
				if r.err != nil {
					t.Fatalf("RunNonInteractive: %v", r.err)
				}
				if r.outcome.ExitCode != 7 {
					t.Errorf("exit code = %d, want 7", r.outcome.ExitCode)
				}
				if got := srv.exitMessage(t).GetExitValue(); got != 7 {
					t.Errorf("recorded exit value = %d, want 7", got)
				}
			})
		}
	}
}

// Every byte value, and far more than any pipe or socket buffer holds.
func binaryPayload() []byte {
	payload := make([]byte, 3<<20)
	src := rand.NewChaCha8([32]byte{1})
	_, _ = src.Read(payload)
	return payload
}

func TestCapturedStdinReachesTheChildIntactWithEOF(t *testing.T) {
	stdinKinds := map[string]func(t *testing.T, payload []byte) *os.File{
		"pipe": func(t *testing.T, payload []byte) *os.File {
			r, w := pipes(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = w.Write(payload)
				_ = w.Close()
			}()
			t.Cleanup(func() { _ = r.Close(); <-done })
			return r
		},
		"half-closed socket": func(t *testing.T, payload []byte) *os.File {
			session, client := socketPair(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = client.Write(payload)
				_ = unix.Shutdown(int(client.Fd()), unix.SHUT_WR)
			}()
			t.Cleanup(func() { _ = session.Close(); <-done })
			return session
		},
		"regular file": func(t *testing.T, payload []byte) *os.File {
			path := t.TempDir() + "/stdin"
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			return f
		},
	}
	for kind, open := range stdinKinds {
		t.Run(kind, func(t *testing.T) {
			srv := newStreamServer(t)
			cfg := streamConfig(srv.addr)
			cfg.LogStdout = new(false)
			payload := binaryPayload()
			in := open(t, payload)
			copied := t.TempDir() + "/copied"

			spec := shellSpec(cfg, StdIO{In: in, Out: devNull(t), Err: devNull(t)},
				"cat > "+copied+"; exit 3")
			r := startSession(t, spec, func() { _ = in.Close() })()
			if r.err != nil {
				t.Fatalf("RunNonInteractive: %v", r.err)
			}
			if r.outcome.ExitCode != 3 {
				t.Errorf("exit code = %d, want 3", r.outcome.ExitCode)
			}
			got, err := os.ReadFile(copied)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("child read %d bytes, want the %d sent, unchanged", len(got), len(payload))
			}
			srv.exitMessage(t)
			if rec := srv.stream("stdin"); !bytes.Equal(rec, payload) {
				t.Errorf("recorded %d bytes of stdin, want the %d sent, unchanged", len(rec), len(payload))
			}
		})
	}
}

// A child that stops reading part-way leaves the relay blocked in a write.
// What did reach the child must be in the record all the same.
func TestStdinDeliveredToAChildThatExitsEarlyIsRecorded(t *testing.T) {
	for name, script := range map[string]string{
		"child exits":                      "head -c 100000 > \"$OUT\"",
		"descendant keeps the pipe unread": "exec 3<&0; head -c 100000 > \"$OUT\"; sleep 1 <&3 >/dev/null 2>&1 &",
	} {
		t.Run(name, func(t *testing.T) {
			srv := newStreamServer(t)
			payload := binaryPayload()
			r, w := pipes(t)
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				_, _ = w.Write(payload) // fails once the read end is closed below
			}()
			t.Cleanup(func() { _ = r.Close(); <-sent })

			out := t.TempDir() + "/consumed"
			t.Setenv("OUT", out)
			spec := shellSpec(streamConfig(srv.addr), StdIO{In: r, Out: devNull(t), Err: devNull(t)}, script)
			res := startSession(t, spec, func() { _ = r.Close() })()
			if res.err != nil || res.outcome.ExitCode != 0 {
				t.Fatalf("RunNonInteractive: exit=%d err=%v", res.outcome.ExitCode, res.err)
			}
			consumed, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if len(consumed) != 100000 {
				t.Fatalf("child consumed %d bytes, want 100000", len(consumed))
			}
			srv.exitMessage(t)
			rec := srv.stream("stdin")
			if !bytes.HasPrefix(rec, consumed) {
				t.Errorf("recorded stdin (%d bytes) does not cover the %d the child consumed", len(rec), len(consumed))
			}
			if !bytes.HasPrefix(payload, rec) {
				t.Errorf("recorded stdin is not a prefix of what was sent")
			}
		})
	}
}

// shortWriter delivers half of what it is given and then fails.
type shortWriter struct{ got bytes.Buffer }

func (w *shortWriter) Write(p []byte) (int, error) {
	n, _ := w.got.Write(p[:len(p)/2])
	return n, errors.New("reader went away")
}

func TestPartlyDeliveredChunkIsRecordedWhole(t *testing.T) {
	var dst shortWriter
	var recorded []byte
	copyRecording(&dst, bytes.NewReader([]byte("rm -rf /srv/data\n")), func(b []byte) {
		recorded = append(recorded, b...)
	})
	if want := "rm -rf /srv/data\n"; string(recorded) != want {
		t.Errorf("recorded %q after delivering %q, want %q", recorded, dst.got.String(), want)
	}
}

// A start that is retried, as when exec tracing is refused, wires the streams a
// second time. Nothing may have taken input for the abandoned attempt.
func TestWiringStreamsDoesNotConsumeInput(t *testing.T) {
	r, w := pipes(t)
	spec := RunSpec{Config: streamConfig("unused"), Std: StdIO{In: r, Out: devNull(t), Err: devNull(t)}}

	var wired streamPipes
	for range 2 {
		closeAll(wired.child)
		closeAll(wired.drains)
		var err error
		wired, err = spec.wireStreams(exec.Command("/bin/true"), &Recorder{}, spec.capturedStreams(), nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer func() { closeAll(wired.child); closeAll(wired.drains) }()
	if len(wired.copiers) != 3 {
		t.Fatalf("copiers = %d, want one per captured stream, none yet running", len(wired.copiers))
	}
	if _, err := w.WriteString("first line\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "first line\n" {
		t.Errorf("input left for the child = %q, want all of it", got)
	}
}

func TestStoppedReaderGivesUpWithoutTouchingTheSource(t *testing.T) {
	session, client := socketPair(t)
	stopR, stopW := pipes(t)
	before, err := unix.FcntlInt(session.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	in := stoppableReader{src: session, stop: stopR}

	if _, err := client.WriteString("abc"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := in.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("Read = %q, %v; want \"abc\"", buf[:n], err)
	}

	read := make(chan error, 1)
	go func() {
		_, err := in.Read(buf)
		read <- err
	}()
	_ = stopW.Close()
	select {
	case err := <-read:
		if !errors.Is(err, errReadStopped) {
			t.Errorf("Read after stop = %v, want errReadStopped", err)
		}
	case <-time.After(sessionEnd):
		_ = client.Close()
		t.Fatal("closing the stop pipe did not release the reader")
	}

	after, err := unix.FcntlInt(session.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("file status flags changed from %#x to %#x", before, after)
	}
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot count descriptors: %v", err)
	}
	return len(entries)
}

func TestCapturedSessionLeaksNoDescriptors(t *testing.T) {
	run := func(t *testing.T) {
		srv := newStreamServer(t)
		r, w := pipes(t)
		null := devNull(t)
		res := startSession(t, shellSpec(streamConfig(srv.addr), StdIO{In: r, Out: null, Err: null}, "true"),
			func() { _ = w.Close() })()
		if res.err != nil {
			t.Fatalf("RunNonInteractive: %v", res.err)
		}
		srv.exitMessage(t)
	}
	// The first run opens whatever the runtime keeps for good.
	t.Run("warm up", run)
	before := openDescriptors(t)
	for range 5 {
		t.Run("session", run)
	}
	if after := openDescriptors(t); after > before {
		t.Errorf("open descriptors grew from %d to %d over five sessions", before, after)
	}
}
