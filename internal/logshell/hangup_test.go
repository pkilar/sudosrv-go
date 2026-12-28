// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/hangup_test.go
package logshell

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// The recorder is exercised as a process of its own: what a signal does to it is
// the thing under test.
const (
	hangupEnvMode    = "LOGSH_HANGUP_MODE" // "pty" or "pipe"
	hangupEnvServer  = "LOGSH_HANGUP_SERVER"
	hangupEnvJournal = "LOGSH_HANGUP_JOURNAL"
	hangupEnvScript  = "LOGSH_HANGUP_SCRIPT"
	hangupEnvGrace   = "LOGSH_HANGUP_GRACE"
	hangupEnvExpiry  = "LOGSH_HANGUP_EXPIRY"
	hangupEnvCmdLog  = "LOGSH_HANGUP_CMDLOG"
	// The largest file the helper may write, to stand in for a full spool.
	hangupEnvFileLimit = "LOGSH_HANGUP_FSIZE"
	hangupEnvFailOpen  = "LOGSH_HANGUP_FAIL_OPEN"
)

// unreachableServer is an address nothing listens on, so that a journalled
// session is left in the spool where the test can read it.
const unreachableServer = "127.0.0.1:1"

func TestHangupHelperProcess(t *testing.T) {
	mode := os.Getenv(hangupEnvMode)
	if mode == "" {
		t.Skip("helper for the hangup tests")
	}
	if d, err := time.ParseDuration(os.Getenv(hangupEnvGrace)); err == nil {
		hangupGrace, hangupDrain = d, d/2
	}
	journalRetryBudget = time.Second

	cfg := testConfig(os.Getenv(hangupEnvServer))
	cfg.Server.JournalDirectory = os.Getenv(hangupEnvJournal)
	cfg.FailClosed = os.Getenv(hangupEnvFailOpen) == ""
	if n, err := strconv.ParseUint(os.Getenv(hangupEnvFileLimit), 10, 64); err == nil {
		// The runtime ignores SIGXFSZ, so a write past the limit fails.
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: n, Max: n}); err != nil {
			os.Exit(125)
		}
	}
	spec := RunSpec{
		Config:     cfg,
		Invocation: Invocation{Name: "lsh", Args: []string{"-c", os.Getenv(hangupEnvScript)}},
		ShellPath:  "/bin/sh",
		EnvShell:   "/bin/sh",
		Std:        StdStreams(),
	}
	if d, err := time.ParseDuration(os.Getenv(hangupEnvExpiry)); err == nil {
		spec.ExpiryDeadline = time.Now().Add(d)
	}
	if os.Getenv(hangupEnvCmdLog) != "" {
		cfg.CommandLog.Enabled = true
		// Written nowhere, not to the syslog OpenCommandLog dials: a container
		// has none, and these tests are about the traced session, which the
		// configuration asks for whatever becomes of its records.
		spec.CmdLog = &CommandLog{maxLen: DefaultCommandLogMaxLen, out: func(string) {}}
	}

	// The error is left unread: an undeliverable journal is reported through it,
	// which most of these tests expect, and the user's terminal may not be read,
	// so nothing is printed.
	var outcome Outcome
	if mode == "pty" {
		outcome, _ = RunRecorded(context.Background(), spec, StdTerminal())
	} else {
		outcome, _ = RunNonInteractive(context.Background(), spec)
	}
	os.Exit(outcome.ExitCode)
}

// outputLog collects what the user's end of the session received.
type outputLog struct {
	mu   sync.Mutex
	data []byte
}

func (o *outputLog) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data = append(o.data, p...)
	return len(p), nil
}

func (o *outputLog) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return string(o.data)
}

type hangupSession struct {
	t       *testing.T
	cmd     *exec.Cmd
	journal string
	out     *outputLog
	// terminal is the user's end of an interactive session.
	terminal *PTY
	// stdin is the user's end of a session without a terminal.
	stdin  *os.File
	exited chan struct{}
	start  time.Time
}

type hangupOptions struct {
	mode    string
	script  string
	server  string // "" for a journal that cannot be delivered
	journal string // "" for a temporary one, "-" to stream
	grace   time.Duration
	extra   []string
	// stalled leaves the user's terminal unread.
	stalled bool
}

func startHangupSession(t *testing.T, o hangupOptions) *hangupSession {
	t.Helper()
	s := &hangupSession{t: t, out: &outputLog{}, exited: make(chan struct{}), journal: o.journal}
	switch o.journal {
	case "":
		s.journal = t.TempDir()
	case "-":
		s.journal = ""
	}
	if o.server == "" {
		o.server = unreachableServer
	}
	if o.grace == 0 {
		o.grace = 2 * time.Second
	}

	s.cmd = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHangupHelperProcess$")
	s.cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0",
		hangupEnvMode+"="+o.mode, hangupEnvServer+"="+o.server, hangupEnvJournal+"="+s.journal,
		hangupEnvScript+"="+o.script, hangupEnvGrace+"="+o.grace.String())
	s.cmd.Env = append(s.cmd.Env, o.extra...)

	var drained sync.WaitGroup
	if o.mode == "pty" {
		// Not outerTerminal: it leaves the master in blocking mode, where Close
		// is deferred while a read is pending and so never hangs up.
		outer, err := OpenPTY()
		if err != nil {
			t.Fatal(err)
		}
		slave, err := outer.OpenSlave()
		if err != nil {
			t.Fatal(err)
		}
		_ = outer.SetWinSize(WinSize{Rows: 24, Cols: 80})
		s.terminal = outer
		s.cmd.Stdin, s.cmd.Stdout, s.cmd.Stderr = slave, slave, slave
		// As sshd starts a login shell: leading its own session, with the
		// terminal as its controlling terminal.
		s.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := s.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = slave.Close()
		if !o.stalled {
			drained.Go(func() { _, _ = io.Copy(s.out, outer.Master) })
		}
	} else {
		inR, inW := pipes(t)
		outR, outW := pipes(t)
		s.stdin = inW
		s.cmd.Stdin, s.cmd.Stdout = inR, outW
		if err := s.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()
		_ = outW.Close()
		if !o.stalled {
			drained.Go(func() { _, _ = io.Copy(s.out, outR) })
		}
		// Whatever still holds the helper's output is not waited for.
		t.Cleanup(func() { _ = outR.Close() })
	}
	go func() {
		defer close(s.exited)
		_ = s.cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = s.cmd.Process.Kill()
		<-s.exited
		if s.terminal != nil {
			_ = s.terminal.Close()
		}
		drained.Wait()
	})
	return s
}

// await waits until the user's end has received want.
func (s *hangupSession) await(want string) {
	s.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(s.out.String(), want) {
		if time.Now().After(deadline) {
			s.t.Fatalf("no %q from the session; got %q", want, s.out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *hangupSession) signal(sig syscall.Signal) {
	s.t.Helper()
	s.start = time.Now()
	if err := s.cmd.Process.Signal(sig); err != nil {
		s.t.Fatalf("signal %v: %v", sig, err)
	}
}

// disconnect is what sshd does when the client goes away.
func (s *hangupSession) disconnect() {
	s.start = time.Now()
	_ = s.terminal.Close()
}

// wantExit waits for the recorder and checks the status it reported.
func (s *hangupSession) wantExit(code int) {
	s.t.Helper()
	select {
	case <-s.exited:
	case <-time.After(30 * time.Second):
		s.t.Fatalf("the recorder is still running; user saw %q", s.out.String())
	}
	if got := s.cmd.ProcessState.ExitCode(); got != code {
		s.t.Errorf("recorder ended with %v, want exit status %d; user saw %q", s.cmd.ProcessState, code, s.out.String())
	}
}

type journalled struct {
	output string
	alerts []string
	exit   *pb.ExitMessage
}

// readSpool checks that the spool holds one journal, parked as undelivered and
// complete enough to be delivered later, and returns what it recorded.
func readSpool(t *testing.T, dir string) journalled {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || !strings.HasSuffix(files[0], JournalSuffix+journalUndelivered) {
		t.Fatalf("spool = %q, want one undelivered journal", files)
	}
	if _, _, err := validateJournal(files[0]); err != nil {
		t.Fatalf("journal does not validate: %v", err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	var j journalled
	var output strings.Builder
	for {
		msg, err := logsrvclient.ReadMessage(f)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read journal: %v", err)
		}
		output.Write(msg.GetTtyoutBuf().GetData())
		output.Write(msg.GetStdoutBuf().GetData())
		output.Write(msg.GetStderrBuf().GetData())
		if alert := msg.GetAlertMsg(); alert != nil {
			if j.exit != nil {
				t.Error("alert recorded after the exit")
			}
			if alert.GetAlertTime() == nil || len(alert.GetInfoMsgs()) == 0 {
				t.Errorf("alert %q lacks its time or the session it belongs to", alert.GetReason())
			}
			j.alerts = append(j.alerts, alert.GetReason())
		}
		if exit := msg.GetExitMsg(); exit != nil {
			j.exit = exit
		}
	}
	j.output = output.String()
	if j.exit == nil {
		t.Fatal("journal has no ExitMessage")
	}
	return j
}

func wantRecorded(t *testing.T, output string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(output, w) {
			t.Errorf("record lacks %q; recorded %q", w, output)
		}
	}
}

// hangupAware prints on the way out whichever signal reaches it. The markers are
// computed so that they cannot match the echo of a command line.
const hangupAware = `trap 'echo during-$((1+1)); exit 7' HUP TERM INT QUIT
echo before-$((1+1))
echo ready-$((1+1))
while :; do sleep 0.1; done`

var endingSignals = map[string]syscall.Signal{
	"HUP": syscall.SIGHUP, "TERM": syscall.SIGTERM, "INT": syscall.SIGINT, "QUIT": syscall.SIGQUIT,
}

// Each signal that ends a login leaves a finished record: the output from before
// and during the hangup, the shell's status, and a journal that can be sent.
func TestSignalFinalisesSessionRecord(t *testing.T) {
	for _, mode := range []string{"pty", "pipe"} {
		for name, sig := range endingSignals {
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				s := startHangupSession(t, hangupOptions{mode: mode, script: hangupAware})
				s.await("ready-2")
				s.signal(sig)
				s.wantExit(128 + int(sig))

				j := readSpool(t, s.journal)
				wantRecorded(t, j.output, "before-2", "during-2")
				if got := j.exit.GetExitValue(); got != 7 {
					t.Errorf("recorded exit value = %d, want the shell's 7", got)
				}
			})
		}
	}
}

// A dropped connection is the ordinary way to get there. The session is
// delivered, whether it was journalled first or streamed.
func TestDisconnectDeliversSessionRecord(t *testing.T) {
	for name, journal := range map[string]string{"journal": "", "stream": "-"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newMockServer(t)
			s := startHangupSession(t, hangupOptions{mode: "pty", script: hangupAware, server: srv.addr, journal: journal})
			s.await("ready-2")
			s.disconnect()
			s.wantExit(128 + int(syscall.SIGHUP))

			waitForExit(t, srv)
			out, _, _, exit, _ := srv.snapshot()
			wantRecorded(t, out, "before-2", "during-2")
			if got := exit.GetExitValue(); got != 7 {
				t.Errorf("recorded exit value = %d, want the shell's 7", got)
			}
			if s.journal != "" {
				if files, _ := filepath.Glob(filepath.Join(s.journal, "*")); len(files) != 0 {
					t.Errorf("spool still holds %q after delivery", files)
				}
			}
		})
	}
}

// A shell that will not hang up is killed once its time is up, and the record
// says so.
func TestChildIgnoringHangupIsKilled(t *testing.T) {
	const script = `trap '' HUP TERM INT QUIT
echo ready-$((1+1))
while :; do sleep 0.1; done`
	for _, mode := range []string{"pty", "pipe"} {
		for _, expiry := range []string{"", "5m"} {
			t.Run(mode+"/expiry="+expiry, func(t *testing.T) {
				t.Parallel()
				s := startHangupSession(t, hangupOptions{mode: mode, script: script, grace: 500 * time.Millisecond,
					extra: []string{hangupEnvExpiry + "=" + expiry}})
				s.await("ready-2")
				s.signal(syscall.SIGHUP)
				s.wantExit(128 + int(syscall.SIGHUP))
				if took := time.Since(s.start); took > 10*time.Second {
					t.Errorf("ending the session took %v", took)
				}
				j := readSpool(t, s.journal)
				wantRecorded(t, j.output, "ready-2")
				if j.exit.GetSignal() != "KILL" {
					t.Errorf("recorded signal = %q, want KILL", j.exit.GetSignal())
				}
			})
		}
	}
}

// Neither letting go of the session's streams nor being traced gets a shell out
// of the kill.
func TestDetachedOrTracedChildIgnoringHangupIsKilled(t *testing.T) {
	const detached = `trap '' HUP
echo ready-$((1+1))
exec >/dev/null 2>&1 </dev/null
while :; do sleep 0.1; done`
	const attached = `trap '' HUP
echo ready-$((1+1))
while :; do sleep 0.1; done`
	for name, tc := range map[string]struct {
		mode, script string
		extra        []string
	}{
		"pty detached":  {mode: "pty", script: detached},
		"pipe detached": {mode: "pipe", script: detached},
		"pty traced":    {mode: "pty", script: attached, extra: []string{hangupEnvCmdLog + "=1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startHangupSession(t, hangupOptions{mode: tc.mode, script: tc.script,
				grace: 500 * time.Millisecond, extra: tc.extra})
			s.await("ready-2")
			s.signal(syscall.SIGHUP)
			s.wantExit(128 + int(syscall.SIGHUP))
			if j := readSpool(t, s.journal); j.exit.GetSignal() != "KILL" {
				t.Errorf("recorded signal = %q, want KILL", j.exit.GetSignal())
			}
		})
	}
}

// A process that left the session with the terminal in hand cannot be
// signalled as part of it, and still cannot hold the record open.
func TestJobOutsideSessionDoesNotBlockFinalisation(t *testing.T) {
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skip("setsid is not installed")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	script := setsid + ` sh -c 'echo $$ > ` + pidFile + `; exec sleep 60' &
sleep 0.5
echo ready-$((1+1))
sleep 60`
	s := startHangupSession(t, hangupOptions{mode: "pty", script: script, grace: 500 * time.Millisecond})
	s.await("ready-2")
	t.Cleanup(func() { killFromFile(pidFile) })
	s.signal(syscall.SIGHUP)
	s.wantExit(128 + int(syscall.SIGHUP))
	readSpool(t, s.journal)
}

// A job that ignores the hangup and holds the session's output open cannot keep
// the record from being finished.
func TestJobHoldingOutputDoesNotBlockFinalisation(t *testing.T) {
	for _, mode := range []string{"pty", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			pidFile := filepath.Join(t.TempDir(), "pid")
			script := `trap '' HUP
sleep 60 &
echo $! > ` + pidFile + `
trap - HUP
echo ready-$((1+1))
wait`
			s := startHangupSession(t, hangupOptions{mode: mode, script: script, grace: 500 * time.Millisecond})
			s.await("ready-2")
			t.Cleanup(func() { killFromFile(pidFile) })
			s.signal(syscall.SIGHUP)
			s.wantExit(128 + int(syscall.SIGHUP))
			if took := time.Since(s.start); took > 10*time.Second {
				t.Errorf("ending the session took %v", took)
			}
			j := readSpool(t, s.journal)
			wantRecorded(t, j.output, "ready-2")
			if j.exit.GetSignal() != "HUP" {
				t.Errorf("recorded signal = %q, want HUP", j.exit.GetSignal())
			}
		})
	}
}

func killFromFile(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// With job control the foreground command has a process group of its own, and
// losing the terminal reaches it too.
func TestHangupReachesForegroundJob(t *testing.T) {
	const script = `set -m
sh -c 'trap "echo job-hung-$((1+1)); exit" HUP; echo ready-$((1+1)); while :; do sleep 0.1; done'`
	s := startHangupSession(t, hangupOptions{mode: "pty", script: script})
	s.await("ready-2")
	s.signal(syscall.SIGTERM)
	s.wantExit(128 + int(syscall.SIGTERM))
	wantRecorded(t, readSpool(t, s.journal).output, "job-hung-2")
}

// A stopped command cannot act on a hangup until it is continued.
func TestHangupResumesStoppedShell(t *testing.T) {
	const script = `trap 'echo resumed-$((1+1)); exit' HUP
echo ready-$((1+1))
kill -STOP $$
while :; do sleep 0.1; done`
	s := startHangupSession(t, hangupOptions{mode: "pty", script: script, grace: 5 * time.Second})
	s.await("ready-2")
	time.Sleep(200 * time.Millisecond) // for the shell to stop itself
	s.signal(syscall.SIGHUP)
	s.wantExit(128 + int(syscall.SIGHUP))
	wantRecorded(t, readSpool(t, s.journal).output, "resumed-2")
}

// A client that has stopped reading leaves logsh blocked writing to it; the
// hangup gives up on the user and keeps the record.
func TestHangupWithStalledUserTerminal(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	script := `trap 'exit' HUP
i=0; while [ $i -lt 4000 ]; do echo line-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done &
sleep 1; : > ` + ready + `
wait; sleep 60`
	for _, mode := range []string{"pty", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			_ = os.Remove(ready)
			s := startHangupSession(t, hangupOptions{mode: mode, script: script, stalled: true, grace: time.Second})
			deadline := time.Now().Add(20 * time.Second)
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("session never started")
				}
				time.Sleep(10 * time.Millisecond)
			}
			s.signal(syscall.SIGTERM)
			s.wantExit(128 + int(syscall.SIGTERM))
			j := readSpool(t, s.journal)
			wantRecorded(t, j.output, "line-0-")
			// Giving up on the user is not a failure of their output.
			if len(j.alerts) != 0 {
				t.Errorf("alerts = %q, want none", j.alerts)
			}
		})
	}
}

// A second signal arrives while the record is still being finished.
func TestSignalDuringFinalisationKeepsRecord(t *testing.T) {
	// Accepts connections and never answers, so that delivery takes a while.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dialled := make(chan struct{})
	served := make(chan struct{})
	go func() {
		defer close(served)
		var once sync.Once
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			once.Do(func() { close(dialled) })
			time.Sleep(time.Second)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-served })

	s := startHangupSession(t, hangupOptions{mode: "pty", script: hangupAware, server: ln.Addr().String()})
	s.await("ready-2")
	s.signal(syscall.SIGHUP)
	select {
	case <-dialled:
	case <-time.After(20 * time.Second):
		t.Fatal("the journal was never flushed")
	}
	for _, sig := range endingSignals {
		s.signal(sig)
	}
	s.wantExit(128 + int(syscall.SIGHUP))
	wantRecorded(t, readSpool(t, s.journal).output, "during-2")
}

// A signal that lands while the server is still taking the session on must not
// be followed by a shell.
func TestSignalBeforeShellStartsNoShell(t *testing.T) {
	for _, mode := range []string{"pty", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			accepted, answer := make(chan struct{}), make(chan struct{})
			exit := make(chan *pb.ExitMessage, 1)
			served := make(chan struct{})
			go func() {
				defer close(served)
				defer close(exit)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				proc := protocol.NewProcessor(conn, conn)
				for {
					msg, err := proc.ReadClientMessage()
					if err != nil {
						return
					}
					var reply *pb.ServerMessage
					switch {
					case msg.GetHelloMsg() != nil:
						reply = &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "slow"}}}
					case msg.GetAcceptMsg() != nil:
						close(accepted)
						<-answer
						reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "slow"}}
					case msg.GetExitMsg() != nil:
						exit <- msg.GetExitMsg()
						reply = &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{TvSec: 1 << 20}}}
					default:
						continue
					}
					if err := proc.WriteServerMessage(reply); err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { _ = ln.Close(); <-served })

			marker := filepath.Join(t.TempDir(), "ran")
			s := startHangupSession(t, hangupOptions{mode: mode, script: ": > " + marker,
				server: ln.Addr().String(), journal: "-"})
			select {
			case <-accepted:
			case <-time.After(20 * time.Second):
				t.Fatal("no AcceptMessage")
			}
			s.signal(syscall.SIGTERM)
			time.Sleep(300 * time.Millisecond) // for the signal to be taken
			close(answer)
			s.wantExit(128 + int(syscall.SIGTERM))

			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the shell ran after the session was ended (stat: %v)", err)
			}
			got := <-exit
			if got == nil || got.GetSignal() != "TERM" {
				t.Errorf("exit record = %v, want signal TERM", got)
			}
		})
	}
}

// Certificate expiry still reaches the jobs a hung-up session leaves behind.
func TestExpiryOutlivesHangup(t *testing.T) {
	dir := t.TempDir()
	pidFile, marker := filepath.Join(dir, "pid"), filepath.Join(dir, "after-expiry")
	script := `nohup sh -c 'sleep 8; : > ` + marker + `' >/dev/null 2>&1 </dev/null &
echo $! > ` + pidFile + `
echo ready-$((1+1))
sleep 60`
	s := startHangupSession(t, hangupOptions{mode: "pty", script: script,
		extra: []string{hangupEnvExpiry + "=4s"}})
	s.await("ready-2")
	t.Cleanup(func() { killFromFile(pidFile) })
	started := time.Now()
	s.disconnect()
	s.wantExit(128 + int(syscall.SIGHUP))
	readSpool(t, s.journal)

	time.Sleep(time.Until(started.Add(9 * time.Second)))
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a background job ran on past certificate expiry (stat: %v)", err)
	}
}

// The reader of an idle keyboard must not hold up the end of an expired session.
func TestExpiryEndsSessionWithIdleKeyboard(t *testing.T) {
	s := startHangupSession(t, hangupOptions{mode: "pty", script: "echo ready-$((1+1)); sleep 60",
		extra: []string{hangupEnvExpiry + "=2s"}})
	s.await("ready-2")
	s.wantExit(128 + int(syscall.SIGKILL))
	readSpool(t, s.journal)
}

// Under exec tracing the signals reach the shell through the tracer.
func TestHangupWithCommandLog(t *testing.T) {
	s := startHangupSession(t, hangupOptions{mode: "pty", script: hangupAware,
		extra: []string{hangupEnvCmdLog + "=1"}})
	s.await("ready-2")
	s.disconnect()
	s.wantExit(128 + int(syscall.SIGHUP))
	wantRecorded(t, readSpool(t, s.journal).output, "during-2")
}
