package logshell

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"

	"golang.org/x/sys/unix"
)

// ignores is how a session refuses to be hung up.
const ignores = "trap '' HUP INT TERM; "

// refusingSink cannot write the records refuse picks out.
type refusingSink struct {
	*journalSink
	refuse func(*pb.ClientMessage) bool
}

func (s *refusingSink) Send(msg *pb.ClientMessage) error {
	if s.refuse(msg) {
		return errDiskFull
	}
	return s.journalSink.Send(msg)
}

func refuseRecords(t *testing.T, refuse func(*pb.ClientMessage) bool) {
	t.Helper()
	prev := wrapSink
	wrapSink = func(s Sink) Sink {
		journal, ok := s.(*journalSink)
		if !ok {
			t.Errorf("the session records to %T, not a journal", s)
			return s
		}
		return &refusingSink{journalSink: journal, refuse: refuse}
	}
	t.Cleanup(func() { wrapSink = prev })
}

func isInput(msg *pb.ClientMessage) bool {
	return msg.GetStdinBuf() != nil || msg.GetTtyinBuf() != nil
}

// outputWith picks the record of output that holds want.
func outputWith(want string) func(*pb.ClientMessage) bool {
	return func(msg *pb.ClientMessage) bool {
		for _, buf := range []*pb.IoBuffer{msg.GetStdoutBuf(), msg.GetStderrBuf(), msg.GetTtyoutBuf()} {
			if bytes.Contains(buf.GetData(), []byte(want)) {
				return true
			}
		}
		return false
	}
}

// noGrace makes a grace period long enough that a session which gets one is
// plainly seen to.
func noGrace(t *testing.T) {
	t.Helper()
	quicken(t)
	hangupGrace = time.Minute
}

func controllingTerminal(t *testing.T, has bool) {
	t.Helper()
	prev := hasControllingTerminal
	hasControllingTerminal = func() bool { return has }
	t.Cleanup(func() { hasControllingTerminal = prev })
}

// wantKilled waits for the process whose ID is in file to be gone.
func wantKilled(t *testing.T, file string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	fd, err := openProcessFD(pid)
	if errors.Is(err, syscall.ESRCH) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	for {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 5000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if n != 1 {
			t.Errorf("process %d is still running", pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		return
	}
}

// Under fail_closed, output whose record failed is not shown, and the session
// is killed at once however it treats a hangup.
func TestFailClosedShowsNothingItDidNotRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		mode string
		ctty bool
		log  bool
	}{
		"terminal":            {mode: "pty"},
		"terminal, traced":    {mode: "pty", log: true},
		"no terminal":         {mode: "pipe"},
		"no terminal, traced": {mode: "pipe", log: true},
		"run from a terminal": {mode: "pipe", ctty: true},
	} {
		t.Run(name, func(t *testing.T) {
			noGrace(t)
			controllingTerminal(t, tc.ctty)
			captureAlerts(t, nil)
			cfg := spooledConfig(t)
			cfg.FailClosed = true
			cfg.CommandLog.Enabled = tc.log
			refuseRecords(t, outputWith("SECRET"))
			job := filepath.Join(t.TempDir(), "job")

			began := time.Now()
			outcome, shown, err := runFailing(t, cfg, tc.mode, ignores+
				"sleep 60 & echo $! >"+job+"; echo SECRET-$((40+2)); echo two-$((1+1)); wait")

			if elapsed := time.Since(began); elapsed > 20*time.Second {
				t.Errorf("the session took %s to end", elapsed)
			}
			if got := shown(); strings.Contains(got, "SECRET-42") || strings.Contains(got, "two-2") {
				t.Errorf("shown %q", got)
			}
			if outcome.ExitCode != 128+int(syscall.SIGHUP) || !errors.Is(err, errDiskFull) {
				t.Errorf("exit code = %d, err = %v", outcome.ExitCode, err)
			}
			j := readJournal(t, cfg.Server.JournalDirectory)
			exit := j.messages[len(j.messages)-1].GetExitMsg()
			if exit.GetSignal() != "KILL" {
				t.Errorf("the record ends %v, want the shell killed", exit)
			}
			wantKilled(t, job)
		})
	}
}

// A shell without a terminal has a process group of its own to be killed by,
// which reaches what no longer descends from it.
func TestFailClosedKillsTheWholeProcessGroup(t *testing.T) {
	noGrace(t)
	controllingTerminal(t, false)
	captureAlerts(t, nil)
	cfg := spooledConfig(t)
	cfg.FailClosed = true
	refuseRecords(t, outputWith("SECRET"))
	job := filepath.Join(t.TempDir(), "job")

	// The subshell that starts the job is gone before the record fails, and the
	// shell itself too.
	_, _, _ = runFailing(t, cfg, "pipe", ignores+"(sleep 60 & echo $! >"+job+"); echo SECRET")
	wantKilled(t, job)
}

// Under fail_closed, input is handed to the shell only once its record is
// written.
func TestFailClosedRunsNoInputItDidNotRecord(t *testing.T) {
	for _, mode := range []string{"pipe", "pty"} {
		t.Run(mode, func(t *testing.T) {
			noGrace(t)
			captureAlerts(t, nil)
			refuseRecords(t, isInput)
			// Repeated, since a shell could once win the race.
			for range 5 {
				marker := filepath.Join(t.TempDir(), "ran")
				cfg := spooledConfig(t)
				cfg.FailClosed = true
				spec := RunSpec{Config: cfg, ShellPath: "/bin/sh",
					Invocation: Invocation{Name: "lsh", Args: []string{"-c", ignores + "exec /bin/sh -s"}}}
				line := "echo evil >" + marker + "\n"
				var err error
				if mode == "pty" {
					master, slave := outerTerminal(t)
					if _, werr := master.Master.WriteString(line); werr != nil {
						t.Fatal(werr)
					}
					_, err = RunRecorded(t.Context(), spec, TerminalIO{In: slave, Out: &outputLog{}})
				} else {
					std, in, out, errOut := noTerminal(t, false)
					readOut, readErr := out.collect(), errOut.collect()
					if _, werr := in.peer.Write([]byte(line)); werr != nil {
						t.Fatal(werr)
					}
					// The end of the input must not let the shell go on either.
					_ = in.peer.Close()
					spec.Std = std
					_, err = RunNonInteractive(t.Context(), spec)
					readOut()
					readErr()
				}
				if !errors.Is(err, errDiskFull) {
					t.Fatalf("err = %v", err)
				}
				if _, statErr := os.Stat(marker); statErr == nil {
					t.Fatal("ran input that was not recorded")
				}
				if _, got := os.Stat(cfg.Server.JournalDirectory); got != nil {
					t.Fatal(got)
				}
			}
		})
	}
}

// fail_open carries on as before: the input is run, recorded or not.
func TestFailOpenStillRunsInputItCouldNotRecord(t *testing.T) {
	quicken(t)
	captureAlerts(t, nil)
	refuseRecords(t, isInput)
	cfg := spooledConfig(t)
	cfg.FailClosed = false
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	if _, err := in.peer.Write([]byte("echo ran-$((1+1))\n")); err != nil {
		t.Fatal(err)
	}
	_ = in.peer.Close()
	outcome, _ := RunNonInteractive(t.Context(), RunSpec{Config: cfg, ShellPath: "/bin/sh", Std: std,
		Invocation: Invocation{Name: "lsh", Args: []string{"-s"}}})
	if got := string(readOut()); !strings.Contains(got, "ran-2") || outcome.ExitCode != 0 {
		t.Errorf("shown %q, exit code %d", got, outcome.ExitCode)
	}
	readErr()
}

// heldSink does not finish writing until released.
type heldSink struct {
	Sink
	entered, release chan struct{}
}

func (s *heldSink) Send(*pb.ClientMessage) error {
	s.entered <- struct{}{}
	<-s.release
	return nil
}

func (s *heldSink) Close() error { return nil }

// Recording returns once the record is written under fail_closed, and as soon
// as it is queued under fail_open. It is what the relays wait on before they
// pass the bytes on.
func TestRecordingWaitsForTheWriteOnlyWhenFailClosed(t *testing.T) {
	for _, failClosed := range []bool{true, false} {
		held := &heldSink{entered: make(chan struct{}, 1), release: make(chan struct{})}
		sink := newBufferedSink(held)
		cfg := DefaultConfig()
		cfg.FailClosed, cfg.LogTTYIn = failClosed, true
		rec := newRecorder(sink, cfg, time.Now(), "", testAccept(true))

		returned := make(chan error, 1)
		go func() { returned <- rec.TTYIn([]byte("x")) }()
		<-held.entered
		if failClosed {
			select {
			case <-returned:
				t.Error("fail_closed: returned before the record was written")
			case <-time.After(100 * time.Millisecond):
			}
			close(held.release)
			<-returned
		} else {
			<-returned
			close(held.release)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A session already hung up, and in its grace period, is killed as soon as its
// record fails; one that fails first is killed before its input ends.
func TestKillingWaitsForNoGracePeriod(t *testing.T) {
	for _, hungFirst := range []bool{true, false} {
		noGrace(t)
		h := watchHangup()
		steps := make(chan string, 3)
		if !hungFirst {
			h.killNow()
		}
		finished := h.supervise(hangupSteps{
			deliver: func(syscall.Signal) { steps <- "deliver" },
			kill:    func() { steps <- "kill" },
			abandon: func() { steps <- "abandon" },
		})
		want := []string{"kill", "deliver", "abandon"}
		if hungFirst {
			want = []string{"deliver", "kill", "abandon"}
			h.begin(syscall.SIGTERM)
		}
		for i, step := range want {
			if hungFirst && i == 1 {
				h.killNow()
			}
			select {
			case got := <-steps:
				if got != step {
					t.Errorf("hung first %v: step %d is %s, want %s", hungFirst, i, got, step)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("hung first %v: no %s", hungFirst, step)
			}
		}
		finished()
		h.close()
	}
}
