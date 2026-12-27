// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/output_loss_test.go
package logshell

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// quicken shortens the bounds a session is ended within, for one test.
func quicken(t *testing.T) {
	t.Helper()
	grace, drain, budget := hangupGrace, hangupDrain, journalRetryBudget
	hangupGrace, hangupDrain, journalRetryBudget = time.Second, 500*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { hangupGrace, hangupDrain, journalRetryBudget = grace, drain, budget })
}

// spooledConfig journals to a directory whose sessions cannot be delivered, so
// that the test can read them.
func spooledConfig(t *testing.T) *Config {
	t.Helper()
	cfg := testConfig(unreachableServer)
	cfg.Server.JournalDirectory = t.TempDir()
	return cfg
}

// manyLines writes more than any buffer between the shell and the user holds,
// and then stays. It ignores the hangup, so what it wrote before it was killed
// is known.
const manyLines = `trap '' HUP
i=0; while [ $i -lt 3000 ]; do echo line-$i-end; i=$((i+1)); done
echo last-$((1+1))
while :; do sleep 0.1; done`

func wantEveryLine(t *testing.T, output string) {
	t.Helper()
	for i := range 3000 {
		if line := "line-" + strconv.Itoa(i) + "-end"; !strings.Contains(output, line) {
			t.Fatalf("record lacks %q; %d bytes recorded", line, len(output))
		}
	}
	wantRecorded(t, output, "last-2")
}

func wantOutputLost(t *testing.T, j journalled, stream string) {
	t.Helper()
	want := "writing its " + stream + " to the user failed"
	if len(j.alerts) != 1 || !strings.Contains(j.alerts[0], want) {
		t.Errorf("alerts = %q, want one saying %q", j.alerts, want)
	}
}

// failAfter is a terminal that stops accepting output part way through.
type failAfter struct{ left int }

var errTerminalBroke = errors.New("terminal broke")

func (f *failAfter) Write(p []byte) (int, error) {
	if f.left -= len(p); f.left < 0 {
		return 0, errTerminalBroke
	}
	return len(p), nil
}

func devFull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no /dev/full:", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// A terminal that stops taking output, at once or part way, neither ends the
// record nor leaves the shell running.
func TestTerminalWriteFailureKeepsRecordingAndEndsSession(t *testing.T) {
	for name, out := range map[string]func(*testing.T) io.Writer{
		"full from the start": func(t *testing.T) io.Writer { return devFull(t) },
		"fails part way":      func(*testing.T) io.Writer { return &failAfter{left: 500} },
		"reader gone": func(t *testing.T) io.Writer {
			r, w := pipes(t)
			_ = r.Close()
			return w
		},
	} {
		t.Run(name, func(t *testing.T) {
			quicken(t)
			cfg := spooledConfig(t)
			_, slave := outerTerminal(t)
			start := time.Now()
			outcome, err := RunRecorded(t.Context(), RunSpec{Config: cfg, Invocation: Invocation{Name: "lsh",
				Args: []string{"-c", manyLines}}, ShellPath: "/bin/sh"}, TerminalIO{In: slave, Out: out(t)})
			if err == nil {
				t.Error("an undeliverable journal was reported as recorded")
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the session took %v to end", took)
			}
			if want := 128 + int(syscall.SIGHUP); outcome.ExitCode != want {
				t.Errorf("exit code = %d, want %d", outcome.ExitCode, want)
			}
			j := readSpool(t, cfg.Server.JournalDirectory)
			wantEveryLine(t, j.output)
			wantOutputLost(t, j, "terminal output")
		})
	}
}

// With certificate expiry a nested session is recorded as metadata only, on a
// terminal of its own; losing the user ends it all the same.
func TestMetadataSessionEndsWhenOutputFails(t *testing.T) {
	quicken(t)
	cfg := spooledConfig(t)
	_, slave := outerTerminal(t)
	_, err := RunMetadataOnly(t.Context(), RunSpec{Config: cfg, ShellPath: "/bin/sh",
		ExpiryDeadline: time.Now().Add(time.Minute),
		Invocation:     Invocation{Name: "lsh", Args: []string{"-c", "echo out; sleep 60"}},
		Std:            StdIO{In: slave, Out: devFull(t), Err: slave},
	}, Nesting{SudoUID: -1, SudoGID: -1})
	if err == nil {
		t.Error("an undeliverable journal was reported as recorded")
	}
	wantOutputLost(t, readSpool(t, cfg.Server.JournalDirectory), "terminal output")
}

// The same without a terminal, on either output stream.
func TestStreamWriteFailureKeepsRecordingAndEndsSession(t *testing.T) {
	for stream, script := range map[string]string{
		"stdout": manyLines,
		"stderr": "exec >&2\n" + manyLines,
	} {
		t.Run(stream, func(t *testing.T) {
			quicken(t)
			cfg := spooledConfig(t)
			std := StdIO{In: emptyStdin(t), Out: devFull(t), Err: devFull(t)}
			start := time.Now()
			outcome, _ := RunNonInteractive(t.Context(), shellSpec(cfg, std, script))
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the session took %v to end", took)
			}
			if want := 128 + int(syscall.SIGHUP); outcome.ExitCode != want {
				t.Errorf("exit code = %d, want %d", outcome.ExitCode, want)
			}
			j := readSpool(t, cfg.Server.JournalDirectory)
			wantEveryLine(t, j.output)
			wantOutputLost(t, j, stream)
		})
	}
}

// A consumer that goes away costs the command a broken pipe. One that ignores
// it is not left running where nobody can see it, and one that dies of it is
// reported as it always was.
func TestReaderGoneEndsACommandThatCarriesOn(t *testing.T) {
	for name, sockets := range map[string]bool{"pipes": false, "sockets": true} {
		t.Run(name, func(t *testing.T) {
			quicken(t)
			cfg := spooledConfig(t)
			std, _, out, errOut := noTerminal(t, sockets)
			_ = out.peer.Close()
			readErr := errOut.collect()
			start := time.Now()
			spec := shellSpec(cfg, std, "trap '' PIPE; while :; do echo unseen-$((1+1)); sleep 0.1; done")
			spec.Std.In = emptyStdin(t)
			outcome, _ := RunNonInteractive(t.Context(), spec)
			_ = readErr()
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the session took %v to end", took)
			}
			if want := 128 + int(syscall.SIGHUP); outcome.ExitCode != want {
				t.Errorf("exit code = %d, want %d", outcome.ExitCode, want)
			}
			j := readSpool(t, cfg.Server.JournalDirectory)
			wantRecorded(t, j.output, "unseen-2")
			wantOutputLost(t, j, "stdout")
		})
	}
	t.Run("dies of the broken pipe", func(t *testing.T) {
		quicken(t)
		cfg := spooledConfig(t)
		std, _, out, errOut := noTerminal(t, false)
		_ = out.peer.Close()
		readErr := errOut.collect()
		spec := shellSpec(cfg, std, "exec yes")
		spec.Std.In = emptyStdin(t)
		outcome, _ := RunNonInteractive(t.Context(), spec)
		_ = readErr()
		if outcome.Signal != "PIPE" {
			t.Errorf("outcome = %+v, want signal PIPE", outcome)
		}
		if j := readSpool(t, cfg.Server.JournalDirectory); len(j.alerts) != 0 {
			t.Errorf("alerts = %q, want none", j.alerts)
		}
	})
}

// What the command had written when the consumer was found to be gone is in the
// record, although none of it can be delivered.
func TestPendingOutputIsRecordedWhenReaderGone(t *testing.T) {
	r, w := pipes(t)
	// More than one read's worth, already sitting in the pipe.
	want := bytes.Repeat([]byte("x"), relayBufSize+relayBufSize/2)
	if _, err := w.Write(want); err != nil {
		t.Fatal(err)
	}
	hung := watchHangup()
	defer hung.close()
	sink := &keptSink{}
	// The writer is still there: nothing here may wait for it.
	relayStream(failingWriter{syscall.EPIPE}, r, hung, &Recorder{sink: sink, cfg: DefaultConfig()}, "stdout")
	if !bytes.Equal(sink.stdout, want) {
		t.Errorf("recorded %d bytes, want %d", len(sink.stdout), len(want))
	}
	if _, ok := hung.signalled(); ok {
		t.Error("a broken pipe alone hung the session up")
	}
}

// keptSink keeps what was recorded.
type keptSink struct {
	Sink
	stdout, ttyout []byte
}

func (s *keptSink) Send(msg *pb.ClientMessage) error {
	s.stdout = append(s.stdout, msg.GetStdoutBuf().GetData()...)
	s.ttyout = append(s.ttyout, msg.GetTtyoutBuf().GetData()...)
	return nil
}

// A write to the user can block for ever, so what is being written must be in
// the record already.
func TestOutputIsRecordedBeforeItReachesTheUser(t *testing.T) {
	r, w := pipes(t)
	if _, err := w.WriteString("shown"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	sink := &keptSink{}
	var recorded string
	relayOutput(r, writerFunc(func(p []byte) (int, error) {
		recorded = string(sink.ttyout)
		return len(p), nil
	}), &Recorder{sink: sink, cfg: DefaultConfig()}, nil)
	if recorded != "shown" {
		t.Errorf("recorded when written = %q, want %q", recorded, "shown")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Output that fails only after the command has finished is still reported.
func TestWriteFailureAfterTheCommandExitedIsRecorded(t *testing.T) {
	quicken(t)
	cfg := spooledConfig(t)
	std := StdIO{In: emptyStdin(t), Out: devFull(t), Err: devFull(t)}
	outcome, _ := RunNonInteractive(t.Context(), shellSpec(cfg, std, "echo brief-$((1+1))"))
	if want := 128 + int(syscall.SIGHUP); outcome.ExitCode != want {
		t.Errorf("exit code = %d, want %d", outcome.ExitCode, want)
	}
	j := readSpool(t, cfg.Server.JournalDirectory)
	wantRecorded(t, j.output, "brief-2")
	wantOutputLost(t, j, "stdout")
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// A user who closes their standard output is given /dev/null in its place by the
// runtime: nothing fails, nothing is lost and the record is complete.
func TestClosedStandardOutputIsStillRecorded(t *testing.T) {
	journal := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `exec "$0" "$@" >&-`,
		os.Args[0], "-test.run=^TestHangupHelperProcess$")
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0",
		hangupEnvMode+"=pipe", hangupEnvServer+"="+unreachableServer, hangupEnvJournal+"="+journal,
		hangupEnvScript+"=echo unseen-$((1+1))")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("recorder: %v: %s", err, out)
	}
	files, err := filepath.Glob(filepath.Join(journal, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("spool = %q, %v", files, err)
	}
	wantRecorded(t, readSpool(t, journal).output, "unseen-2")
}
