// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/recording_failure_test.go
package logshell

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

var errDiskFull = errors.New("disk full")

// faultySink accepts a number of messages and then fails, either for good or
// only once.
type faultySink struct {
	Sink
	accept int
	once   bool
	// exitToo makes the record of how the session ended fail as well.
	exitToo bool

	mu   sync.Mutex
	sent int
}

func (s *faultySink) Send(msg *pb.ClientMessage) error {
	s.mu.Lock()
	s.sent++
	n := s.sent
	s.mu.Unlock()
	// The markers are let through, as a journal with a little room left would.
	if s.exitToo && msg.GetExitMsg() != nil {
		return errDiskFull
	}
	if !closesRecord(msg) && (n == s.accept+1 || !s.once && n > s.accept) {
		return errDiskFull
	}
	return s.Sink.Send(msg)
}

func (s *faultySink) intact() bool { return true }

// failSinkAfter makes the next session's sink fail after accept messages.
func failSinkAfter(t *testing.T, accept int, once bool) {
	t.Helper()
	prev := wrapSink
	wrapSink = func(s Sink) Sink { return &faultySink{Sink: s, accept: accept, once: once} }
	t.Cleanup(func() { wrapSink = prev })
}

// gatedSink holds the first message until released, then refuses it.
type gatedSink struct {
	Sink
	release chan struct{}
	got     []*pb.ClientMessage
}

func (s *gatedSink) Send(msg *pb.ClientMessage) error {
	<-s.release
	s.got = append(s.got, msg)
	if len(s.got) == 1 {
		return errDiskFull
	}
	return nil
}

func (s *gatedSink) Finish(context.Context, time.Duration) error { return nil }

// Records already queued when one fails are not sent behind the hole; the
// marker and the end of the session are. Records queue up under fail_open;
// under fail_closed each is waited for.
func TestQueuedRecordsAreNotSentBehindAFailure(t *testing.T) {
	inner := &gatedSink{release: make(chan struct{})}
	sink := newBufferedSink(inner)
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{}}}
	cfg := DefaultConfig()
	cfg.FailClosed = false
	rec := newRecorder(sink, cfg, time.Now(), "", accept)
	for _, data := range []string{"one", "two", "three"} {
		if err := rec.TTYOut([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	close(inner.release)
	if err := rec.Exit(t.Context(), 0, "", false); !errors.Is(err, errDiskFull) {
		t.Errorf("Exit = %v, want the failure", err)
	}
	if len(inner.got) != 3 || inner.got[1].GetAlertMsg() == nil || inner.got[2].GetExitMsg() == nil {
		t.Errorf("sent %v, want the failed record, the marker and the exit", inner.got)
	}
}

// The record of how the session ended is part of the record: losing only that
// is not success either, and has not been reported yet.
func TestLostExitRecordIsNotSuccess(t *testing.T) {
	for _, failClosed := range []bool{true, false} {
		quicken(t)
		cfg := spooledConfig(t)
		cfg.FailClosed = failClosed
		prev := wrapSink
		wrapSink = func(s Sink) Sink { return &faultySink{Sink: s, accept: 1000, exitToo: true} }
		t.Cleanup(func() { wrapSink = prev })
		captureAlerts(t, nil)
		outcome, _, err := runFailing(t, cfg, "pipe", "echo brief")
		if !errors.Is(err, errDiskFull) || errors.Is(err, ErrFailureReported) {
			t.Errorf("fail_closed=%v: err = %v", failClosed, err)
		}
		if (outcome.ExitCode != 0) != failClosed {
			t.Errorf("fail_closed=%v: exit code = %d", failClosed, outcome.ExitCode)
		}
	}
}

// alertLog counts the local alerts, and runs then on the first.
type alertLog struct {
	mu       sync.Mutex
	messages []string
}

func (a *alertLog) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.messages...)
}

func captureAlerts(t *testing.T, then func()) *alertLog {
	t.Helper()
	a := &alertLog{}
	prev := recordingAlert
	recordingAlert = func(message string) {
		a.mu.Lock()
		a.messages = append(a.messages, message)
		first := len(a.messages) == 1
		a.mu.Unlock()
		if first && then != nil {
			then()
		}
	}
	t.Cleanup(func() { recordingAlert = prev })
	return a
}

// chatty keeps producing records, and leaves marker behind if it gets to the
// end.
func chatty(marker string) string {
	return `i=0; while [ $i -lt 30 ]; do echo tick-$i; sleep 0.1; i=$((i+1)); done; : > ` + marker
}

func wantIncomplete(t *testing.T, j journalled) {
	t.Helper()
	if len(j.alerts) != 1 || !strings.Contains(j.alerts[0], "incomplete") {
		t.Errorf("record alerts = %q, want one saying it is incomplete", j.alerts)
	}
}

// runFailing runs script on a terminal or without one, and returns the outcome
// and what the user was shown.
func runFailing(t *testing.T, cfg *Config, mode, script string) (Outcome, func() string, error) {
	t.Helper()
	spec := RunSpec{Config: cfg, Invocation: Invocation{Name: "lsh", Args: []string{"-c", script}}, ShellPath: "/bin/sh"}
	shown := &outputLog{}
	if mode == "pty" {
		_, slave := outerTerminal(t)
		outcome, err := RunRecorded(t.Context(), spec, TerminalIO{In: slave, Out: shown})
		return outcome, shown.String, err
	}
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	t.Cleanup(func() { _ = in.peer.Close() })
	spec.Std = std
	outcome, err := RunNonInteractive(t.Context(), spec)
	stdout, stderr := readOut(), readErr()
	return outcome, func() string { return string(stdout) + string(stderr) }, err
}

func TestRecordingFailureEndsSessionWhenFailClosed(t *testing.T) {
	for _, mode := range []string{"pty", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			quicken(t)
			cfg := spooledConfig(t)
			cfg.FailClosed = true
			failSinkAfter(t, 3, false)
			alerts := captureAlerts(t, nil)
			marker := filepath.Join(t.TempDir(), "finished")

			start := time.Now()
			outcome, shown, err := runFailing(t, cfg, mode, chatty(marker))
			if took := time.Since(start); took > 2500*time.Millisecond {
				t.Errorf("the session took %v to end", took)
			}
			if !errors.Is(err, errDiskFull) || !errors.Is(err, ErrFailureReported) {
				t.Errorf("err = %v, want the sink's failure, marked as reported", err)
			}
			if want := 128 + int(syscall.SIGHUP); outcome.ExitCode != want {
				t.Errorf("exit code = %d, want %d", outcome.ExitCode, want)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the shell ran to the end unrecorded (stat: %v)", err)
			}
			if got := alerts.all(); len(got) != 1 || !strings.Contains(got[0], "ending the session: disk full") {
				t.Errorf("alerts = %q", got)
			}
			if got := shown(); strings.Count(got, "logsh: session recording failed, ending the session") != 1 {
				t.Errorf("user was shown %q", got)
			}
			// What was journalled before the failure is kept, delivered or
			// spooled, and marked.
			wantIncomplete(t, readSpool(t, cfg.Server.JournalDirectory))
		})
	}
}

func TestRecordingFailureWarnsOnceWhenFailOpen(t *testing.T) {
	for _, mode := range []string{"pty", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			quicken(t)
			cfg := spooledConfig(t)
			cfg.FailClosed = false
			failSinkAfter(t, 3, false)
			alerts := captureAlerts(t, nil)
			marker := filepath.Join(t.TempDir(), "finished")

			outcome, shown, err := runFailing(t, cfg, mode, chatty(marker))
			if !errors.Is(err, errDiskFull) || !errors.Is(err, ErrFailureReported) {
				t.Errorf("err = %v, want the sink's failure, marked as reported", err)
			}
			if outcome.ExitCode != 0 {
				t.Errorf("exit code = %d, want the shell's 0", outcome.ExitCode)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Errorf("the session did not run on: %v", err)
			}
			if got := alerts.all(); len(got) != 1 || !strings.Contains(got[0], "NOT being recorded") {
				t.Errorf("alerts = %q, want exactly one", got)
			}
			if got := shown(); strings.Count(got, "logsh: session recording failed") != 1 || !strings.Contains(got, "tick-29") {
				t.Errorf("user was shown %q", got)
			}
			wantIncomplete(t, readSpool(t, cfg.Server.JournalDirectory))
		})
	}
}

// One record lost is enough: nothing is appended behind the hole, even if the
// sink would take it again.
func TestNothingIsRecordedBehindAHole(t *testing.T) {
	quicken(t)
	cfg := spooledConfig(t)
	cfg.FailClosed = false
	failSinkAfter(t, 1, true)
	alerts := captureAlerts(t, nil)
	_, _, _ = runFailing(t, cfg, "pipe", "echo kept-$((1+1)); sleep 0.3; echo lost-$((1+1)); sleep 0.3; echo after-$((1+1))")

	j := readSpool(t, cfg.Server.JournalDirectory)
	wantRecorded(t, j.output, "kept-2")
	if strings.Contains(j.output, "lost-2") || strings.Contains(j.output, "after-2") {
		t.Errorf("recorded %q behind the failure", j.output)
	}
	wantIncomplete(t, j)
	if got := alerts.all(); len(got) != 1 {
		t.Errorf("alerts = %q, want exactly one", got)
	}
}

// A command that finishes before the failure is noticed still does not report
// success under fail_closed.
func TestRecordingFailureOfAShortCommandIsNotSuccess(t *testing.T) {
	for i := range 5 {
		quicken(t)
		cfg := spooledConfig(t)
		cfg.FailClosed = true
		failSinkAfter(t, 0, false)
		alerts := captureAlerts(t, nil)
		outcome, _, err := runFailing(t, cfg, "pipe", "echo brief")
		if outcome.ExitCode == 0 || !errors.Is(err, errDiskFull) {
			t.Fatalf("run %d: exit code = %d, err = %v", i, outcome.ExitCode, err)
		}
		if got := alerts.all(); len(got) > 1 {
			t.Errorf("run %d: alerts = %q", i, got)
		}
	}
}

// The recorder stops vouching for a session it no longer records, so a logsh
// started inside it records itself.
func TestBeaconIsWithdrawnWhenRecordingFails(t *testing.T) {
	quicken(t)
	cfg := spooledConfig(t)
	cfg.FailClosed = false
	failSinkAfter(t, 2, false)

	var before, after error
	asked := make(chan struct{})
	captureAlerts(t, func() {
		_, after = askRecorder(os.Getpid())
		close(asked)
	})
	gate := filepath.Join(t.TempDir(), "gate")
	go func() {
		// While the sink is still sound.
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, before = askRecorder(os.Getpid()); before == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.WriteFile(gate, nil, 0o600)
	}()
	_, _, _ = runFailing(t, cfg, "pipe",
		"while [ ! -e "+gate+" ]; do sleep 0.05; done; echo one; sleep 0.2; echo two; sleep 0.2; echo three; sleep 0.5")
	select {
	case <-asked:
	default:
		t.Fatal("no alert")
	}
	if before != nil {
		t.Errorf("a recording session did not answer: %v", before)
	}
	if after == nil {
		t.Error("the recorder still answered after recording had failed")
	}
}

// Under fail_closed no input reaches a shell that can no longer be recorded.
func TestInputIsWithheldOnceRecordingFailed(t *testing.T) {
	for _, failClosed := range []bool{true, false} {
		cfg := DefaultConfig()
		cfg.FailClosed = failClosed
		rec := &Recorder{cfg: cfg}
		var shell strings.Builder
		w := recordedOnly(&shell, rec)
		_, _ = w.Write([]byte("before;"))
		rec.fail(errDiskFull)
		_, err := w.Write([]byte("after;"))
		want := "before;after;"
		if failClosed {
			want = "before;"
		}
		if shell.String() != want || (err != nil) != failClosed {
			t.Errorf("fail_closed=%v: shell got %q (%v), want %q", failClosed, shell.String(), err, want)
		}
	}
}

// Withholding input must not look like the end of it, which a script could act
// on before the hangup reaches it.
func TestWithheldInputIsNotEndOfInput(t *testing.T) {
	cfg := testConfig(unreachableServer)
	cfg.FailClosed = true
	cfg.LogStdin = new(true)
	r, w := pipes(t)
	spec := RunSpec{Config: cfg, Std: StdIO{In: r, Out: devNull(t), Err: devNull(t)}}
	rec := &Recorder{cfg: cfg, sent: true}
	rec.fail(errDiskFull)

	cmd := exec.Command("/bin/true")
	wired, err := spec.wireStreams(cmd, rec, streamCapture{stdin: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { closeAll(wired.child); closeAll(wired.drains) }()
	var wg sync.WaitGroup
	wg.Go(wired.copiers[0])
	defer wg.Wait()
	defer closeAll(wired.stdin) // what a hangup does

	if _, err := w.WriteString("rm -rf /srv/data\n"); err != nil {
		t.Fatal(err)
	}
	child, ok := cmd.Stdin.(*os.File)
	if !ok {
		t.Fatalf("the command's input is %T, not the relay's pipe", cmd.Stdin)
	}
	if err := child.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := child.Read(make([]byte, 64))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the command read %d bytes, %v; want nothing and no end of input", n, err)
	}
}

// A log server that goes away mid-session ends it under fail_closed, before the
// shell gets much further.
func TestLogServerLostMidSession(t *testing.T) {
	for name, failClosed := range map[string]bool{"fail_closed": true, "fail_open": false} {
		t.Run(name, func(t *testing.T) {
			quicken(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan struct{})
			go func() {
				defer close(served)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				// A restart right after the session was accepted.
				defer func() { _ = conn.Close() }()
				proc := protocol.NewProcessor(conn, conn)
				for _, reply := range []*pb.ServerMessage{
					{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "gone"}}},
					{Type: &pb.ServerMessage_LogId{LogId: "gone"}},
				} {
					if _, err := proc.ReadClientMessage(); err != nil {
						return
					}
					if err := proc.WriteServerMessage(reply); err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { _ = ln.Close(); <-served })

			cfg := testConfig(ln.Addr().String())
			cfg.FailClosed = failClosed
			alerts := captureAlerts(t, nil)
			marker := filepath.Join(t.TempDir(), "finished")
			outcome, _, err := runFailing(t, cfg, "pty", chatty(marker))
			if err == nil {
				t.Error("a session that lost its server was reported as recorded")
			}
			_, statErr := os.Stat(marker)
			if ran := statErr == nil; ran == failClosed {
				t.Errorf("shell ran to the end = %v", ran)
			}
			if (outcome.ExitCode == 0) == failClosed {
				t.Errorf("exit code = %d", outcome.ExitCode)
			}
			if got := alerts.all(); len(got) != 1 {
				t.Errorf("alerts = %q, want exactly one", got)
			}
		})
	}
}

// A spool that fills up part way through a record is left readable: the partial
// record is taken out, and what says how the session ended goes in its place.
func TestFullSpoolLeavesReadableJournal(t *testing.T) {
	for name, expect := range map[string]struct{ closed string }{"fail_closed": {"1"}, "fail_open": {""}} {
		t.Run(name, func(t *testing.T) {
			// The pause lets the small record go in before the large one.
			s := startHangupSession(t, hangupOptions{mode: "pipe",
				script: "echo kept-$((1+1)); sleep 0.5; dd if=/dev/zero bs=30000 count=1 2>/dev/null; sleep 1",
				extra:  []string{hangupEnvFileLimit + "=8192", hangupEnvFailOpen + "=" + map[string]string{"1": "", "": "1"}[expect.closed]}})
			want := 0
			if expect.closed != "" {
				want = 128 + int(syscall.SIGHUP)
			}
			s.wantExit(want)
			j := readSpool(t, s.journal)
			wantRecorded(t, j.output, "kept-2")
			wantIncomplete(t, j)
		})
	}
}

// A torn record that cannot be removed stops the journal being written at all.
func TestJournalStopsAfterATornRecord(t *testing.T) {
	sink, err := newJournalSink(t.TempDir(), testConfig(unreachableServer))
	if err != nil {
		t.Fatal(err)
	}
	// Writing and truncating both fail on a read-only descriptor.
	_ = sink.file.Close()
	if sink.file, err = os.Open(sink.path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}
	if err := sink.Send(msg); err == nil {
		t.Fatal("write to a read-only journal succeeded")
	}
	if sink.intact() {
		t.Error("journal still considered readable")
	}
	if err := sink.Send(msg); !errors.Is(err, sink.torn) {
		t.Errorf("second write = %v, want the first failure", err)
	}
	if _, err := logsrvclient.ReadMessage(sink.file); err == nil {
		t.Error("something was written")
	}
}

type failingLog struct{}

func (failingLog) Write([]byte) (int, error) { return 0, errDiskFull }

func TestCommandLogWriteFailureIsReportedOnce(t *testing.T) {
	alerts := captureAlerts(t, nil)
	shown := &outputLog{}
	write := reportingWrites(failingLog{}, shown)
	write("first")
	write("second")
	if got := alerts.all(); len(got) != 1 || !strings.Contains(got[0], "command log write failed") {
		t.Errorf("alerts = %q", got)
	}
	if got := strings.Count(shown.String(), "command log write failed"); got != 1 {
		t.Errorf("user was told %d times", got)
	}
}

// Telling the user never waits for one who has stopped reading.
func TestTellUserGivesUp(t *testing.T) {
	_, w := pipes(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tellUser(w, strings.Repeat("x", 1<<20))
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("still waiting for the user")
	}
}
