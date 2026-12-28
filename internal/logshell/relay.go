// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/relay.go
package logshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// relayBufSize is the read size for both relay directions. 32 KiB is far below
// protocol.MaxMessageSize (2 MiB) so no single buffer can ever be rejected for
// length, and large enough that a burst of output (a build log, `cat` of a big
// file) does not turn into a message per few hundred bytes.
const relayBufSize = 32 * 1024

// signalNames maps a signal to the name the log server expects: the bare name
// with no "SIG" prefix, matching C's sig2str and the validation in
// internal/storage.
var signalNames = map[syscall.Signal]string{
	syscall.SIGHUP: "HUP", syscall.SIGINT: "INT", syscall.SIGQUIT: "QUIT",
	syscall.SIGILL: "ILL", syscall.SIGTRAP: "TRAP", syscall.SIGABRT: "ABRT",
	syscall.SIGBUS: "BUS", syscall.SIGFPE: "FPE", syscall.SIGKILL: "KILL",
	syscall.SIGUSR1: "USR1", syscall.SIGSEGV: "SEGV", syscall.SIGUSR2: "USR2",
	syscall.SIGPIPE: "PIPE", syscall.SIGALRM: "ALRM", syscall.SIGTERM: "TERM",
	syscall.SIGCHLD: "CHLD", syscall.SIGCONT: "CONT", syscall.SIGSTOP: "STOP",
	syscall.SIGTSTP: "TSTP", syscall.SIGTTIN: "TTIN", syscall.SIGTTOU: "TTOU",
	syscall.SIGURG: "URG", syscall.SIGXCPU: "XCPU", syscall.SIGXFSZ: "XFSZ",
	syscall.SIGVTALRM: "VTALRM", syscall.SIGPROF: "PROF", syscall.SIGWINCH: "WINCH",
	syscall.SIGIO: "IO", syscall.SIGSYS: "SYS",
}

func signalName(s syscall.Signal) string {
	if n, ok := signalNames[s]; ok {
		return n
	}
	return ""
}

// Outcome is how a recorded session ended.
type Outcome struct {
	ExitCode   int
	Signal     string // bare name, "" if the shell exited normally
	CoreDumped bool
}

// syslogWarning is the priority for recorder problems that do not stop the
// session.
const syslogWarning = syslog.LOG_WARNING

// ErrRecordingUnavailable reports that recording could not be STARTED, and so
// that no shell was ever spawned.
//
// The distinction is the whole basis of the failure policy. Before the shell
// exists, refusing the session costs the user a login and nothing else, so
// fail-closed is a real option. Once the shell has run, its exit status is a
// fact the user is entitled to and the audit gap has already happened -- the
// only useful response then is to report loudly, not to rewrite history by
// returning a refusal code.
var ErrRecordingUnavailable = errors.New("recording could not be started")

func unavailable(err error) error { return fmt.Errorf("%w: %w", ErrRecordingUnavailable, err) }

// TerminalIO is the user's end of the session: the terminal logsh inherited from
// sshd. It is a parameter rather than os.Stdin/os.Stdout directly so a test can
// drive the relay through a pty pair of its own.
type TerminalIO struct {
	// In must be a real terminal descriptor: the relay reads its termios and
	// window size, so an io.Reader would not do.
	In  *os.File
	Out io.Writer
}

// StdTerminal is the production TerminalIO.
func StdTerminal() TerminalIO { return TerminalIO{In: os.Stdin, Out: os.Stdout} }

// RunRecorded records an interactive session through a second pty, relaying
// bytes between the user's terminal and the shell while streaming a transcript
// to the log server. It returns once the shell has exited and the server has
// confirmed the session is durable.
//
// The ordering here is deliberate and load-bearing: the recorder is started
// BEFORE the shell. If recording cannot begin, no shell has been spawned yet and
// the caller can apply its fail-closed policy on a session that never started,
// rather than having to kill a shell the user is already typing into.
//
// It takes a RunSpec rather than positional arguments for the same reason the
// non-interactive path does: the two entry points -- a login shell and an sshd
// forced command -- differ only in how they resolve what to run, and threading
// each new field through six positional parameters is how the two drift apart.
func RunRecorded(ctx context.Context, spec RunSpec, tio TerminalIO) (Outcome, error) {
	return runRecorded(ctx, spec, tio, nil)
}

// metadataNesting selects a metadata-only record for a nested interactive
// session that still needs a private controlling terminal for expiry teardown.
func runRecorded(ctx context.Context, spec RunSpec, tio TerminalIO, metadataNesting *Nesting) (outcome Outcome, err error) {
	// Held until the record is finalised. See holdFileSizeLimit.
	defer holdFileSizeLimit()()
	// Held from before there is a record until it is finalised. See hangup.
	hung := watchHangup()
	defer hung.close()
	defer func() {
		// Hung up and never recorded: nothing ran, and falling back to an
		// unrecorded shell would start one for a user who has gone.
		if sig, ok := hung.signalled(); ok && errors.Is(err, ErrRecordingUnavailable) {
			outcome, err = signalOutcome(sig), nil
		}
	}()

	cleanupRenewal, renewalErr := spec.prepareRenewal()
	if renewalErr != nil {
		// Nothing has been started. Returned bare, the caller would read this as
		// "the child ran but was not recorded" and exit 0 having run nothing.
		return Outcome{}, unavailable(renewalErr)
	}
	defer cleanupRenewal()
	if err := spec.checkExpiry(); err != nil {
		return Outcome{}, err
	}
	if !spec.ExpiryDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = spec.recordingContext(ctx)
		defer cancel()
	}
	cfg, inv, shellPath, cmdLog := spec.Config, spec.Invocation, spec.ShellPath, spec.CmdLog
	stdin := tio.In
	var owned, userOut []*os.File
	defer func() { closeAll(owned); closeAll(userOut) }()
	input := stdin
	if !spec.ExpiryDeadline.IsZero() {
		var err error
		input, err = expiryFile(stdin, os.O_RDONLY, &owned)
		if err != nil {
			return Outcome{}, unavailable(err)
		}
	}
	userTerminal := tio.Out // for notices; tio.Out becomes the relay's own view
	if output, ok := tio.Out.(*os.File); ok {
		var err error
		tio.Out, err = interruptibleOutput(output, !spec.ExpiryDeadline.IsZero(), &userOut)
		if err != nil {
			return Outcome{}, unavailable(err)
		}
	}

	size, err := GetWinSize(stdin.Fd())
	if err != nil {
		// Not fatal. A terminal that will not report its size still carries a
		// session worth recording; sudoreplay simply has no dimensions to
		// restore. Guessing 80x24 would be a lie in the transcript.
		size = WinSize{}
	}

	pty, err := OpenPTY()
	if err != nil {
		return Outcome{}, unavailable(err)
	}
	defer func() { _ = pty.Close() }()

	if size.Rows != 0 || size.Cols != 0 {
		_ = pty.SetWinSize(size)
	}

	argv0 := ChildArgv0(shellPath, inv.LoginShell)
	argv := append([]string{argv0}, inv.Args...)

	// A metadata-only nested record names the terminal the user is actually on,
	// as runPassthrough does: that is what joins it to the enclosing recorder's
	// transcript. The private pty below exists only so expiry can tear the
	// session down, and its name appears in no other record.
	ttyName := pty.Name
	if metadataNesting != nil {
		ttyName = TTYNameOf(stdin.Fd())
	}
	meta := CollectMeta(ttyName, size, shellPath, argv)
	meta.SessionID = cmdLog.SessionID()
	meta.ApplyNesting(DetectNesting())
	if metadataNesting != nil {
		meta.ApplyNesting(*metadataNesting)
	}
	meta.ApplyAuthInfo(spec.Info, cfg.StripCertRealms)

	var rec *Recorder
	if metadataNesting != nil {
		rec, err = StartEventRecorder(ctx, cfg, meta, false)
	} else {
		rec, err = StartRecorder(ctx, cfg, meta)
	}
	if err != nil {
		return Outcome{}, unavailable(err)
	}
	defer rec.release()

	// Bound only now: the tty name is part of every command record and does not
	// exist until the pty does.
	cmdLog.Bind(meta, rec.LogID())

	slave, err := pty.OpenSlave()
	if err != nil {
		return Outcome{}, unavailable(err)
	}
	// Answer a logsh started inside this session that asks whether it is being
	// recorded. Only a transcript of the output counts, and the answer must be
	// on offer before the shell can start anything.
	var beacon *recorderBeacon
	if metadataNesting == nil && cfg.LogTTYOut {
		beacon = startRecorderBeacon(meta.SessionID)
		beacon.cover([]*os.File{slave}, []*os.File{slave})
	}
	defer beacon.close()
	stopGuard := guardRecording(rec, cfg, hung, beacon, userTerminal)
	defer stopGuard()
	stopNotice := spec.startTerminalExpiryNotice(stdin, &owned, spec.Config)
	defer stopNotice()

	// Closing stopW ends the reading of the user's terminal.
	stopR, stopW, err := os.Pipe()
	if err != nil {
		_ = slave.Close()
		return Outcome{}, unavailable(err)
	}
	// The write end first: closing the read end waits for the reader to return.
	defer func() { _ = stopW.Close(); _ = stopR.Close() }()

	var running *exec.Cmd
	build := func() *exec.Cmd {
		c := exec.Command(shellPath) // #nosec G204 -- see .golangci.yml; allowlisted by ResolveShell
		c.Args = argv
		c.Env = spec.childEnv(WithSessionEnv(PrepareEnv(UserEnvironment(), spec.EnvShell), cmdLog.SessionID()))
		c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
		// Setsid puts the shell in its own session with the INNER pty as
		// controlling terminal, which is what makes job control, ^C and ^Z work
		// inside the recorded session instead of hitting logsh. Ctty is the fd
		// number as the CHILD will see it, i.e. stdin.
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		running = c
		return c
	}

	// Hung up while recording was being set up: start nothing.
	if sig, ok := hung.signalled(); ok {
		_ = slave.Close()
		return recordUnstarted(ctx, rec, cmdLog, sig)
	}

	// The keyboard reader is stopped first: closing what it is waiting on would
	// wait for it instead.
	interrupt := func() {
		_ = stopW.Close()
		closeAll(owned)
		closeAll(userOut)
		_ = pty.Close()
	}
	child, stopExpiry, err := startSessionChild(build, spec, interrupt)
	if err != nil {
		_ = slave.Close()
		return Outcome{}, unavailable(err)
	}

	defer stopExpiry()
	// Drop our copy of the slave. While any descriptor for it remains open in
	// this process, reading the master never reports EOF, so the output relay
	// would block forever after the shell exits and the session would never end.
	_ = slave.Close()

	// Capture BOTH termios states: the saved one to hand back on suspend or at
	// exit, and the raw one to re-apply on resume. Re-deriving raw later would
	// mean recomputing it from whatever the terminal happened to look like at
	// that moment, which after a suspend is not the same thing.
	saved, err := MakeRaw(stdin.Fd())
	var rawState *syscall.Termios
	if err == nil {
		defer func() { _ = SetTermios(stdin.Fd(), saved) }()
		rawState, _ = GetTermios(stdin.Fd())
	}

	// An event-only session accepts no I/O events at all: the server rejects a
	// window-size or suspend event and drops the connection, losing the exit
	// status that is the whole point of a metadata record.
	ioRec := rec
	if metadataNesting != nil {
		ioRec = nil
	}
	stopWinch := watchWindowSize(stdin, pty, ioRec)
	defer stopWinch()

	stopSuspend := watchSuspend(stdin.Fd(), saved, rawState, ioRec)
	defer stopSuspend()

	leader := openSessionLeader(running.Process.Pid)
	defer leader.close()
	finished := hung.supervise(hangupSteps{
		deliver: func(syscall.Signal) {
			_ = stopW.Close()
			closeAll(userOut)
			leader.hangupTerminal(pty)
		},
		kill:    func() { leader.killSession(spec.Info.Auth.Serial) },
		abandon: func() { _ = pty.Close() },
	})
	defer finished()

	relayInput(stoppableReader{src: input, stop: stopR}, pty.Master, rec)
	relayOutput(pty.Master, tio.Out, rec, func(err error) { outputLost(hung, rec, "terminal output", err) })
	// The transcript has ended, whether or not the shell has.
	beacon.close()

	outcome = child.Wait()
	// Before the hangup is put away: a failure found now may still begin one.
	stopGuard()
	finished()
	// Asked now: a signal that arrives while the record is being finalised does
	// not change how the session ended.
	sig, hungUp := hung.signalled()
	stopNotice()
	stopExpiry()
	cmdLog.End(outcome)

	// The shell has already run; its exit status is the truth and must be
	// reported. A failure to durably record it is reported separately, by the
	// caller, so an operator sees the audit gap without the user losing their
	// exit code.
	err = rec.Exit(ctx, outcome.ExitCode, outcome.Signal, outcome.CoreDumped)
	if hungUp {
		outcome = signalOutcome(sig)
	}
	return rec.conclude(outcome, err)
}

// childProc is a started child whose exit status can be collected.
type childProc interface{ Wait() Outcome }

type plainChild struct {
	cmd        *exec.Cmd
	beforeReap func()
}

func (p plainChild) Wait() Outcome {
	if p.beforeReap != nil {
		var info unix.Siginfo
		var err error
		for {
			err = unix.Waitid(unix.P_PID, p.cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err == nil {
			p.beforeReap()
		}
	}
	return waitOutcome(p.cmd)
}

// startChild launches the shell, under exec tracing when the command log wants
// it, and plainly otherwise.
//
// build produces a FRESH exec.Cmd each call. That is not fussiness: a failed
// trace attempt has already forked and killed a process, so its exec.Cmd is
// spent and cannot be reused for the untraced fallback.
type childStartHooks struct {
	before  func() error
	started func(*exec.Cmd)
	exiting func(*exec.Cmd)
}

func startChild(build func() *exec.Cmd, cfg *Config, cmdLog *CommandLog, hooks ...childStartHooks) (childProc, error) {
	check := func() error {
		for _, hook := range hooks {
			if hook.before != nil {
				if err := hook.before(); err != nil {
					return err
				}
			}
		}
		return nil
	}
	started := func(cmd *exec.Cmd) {
		for _, hook := range hooks {
			if hook.started != nil {
				hook.started(cmd)
			}
		}
	}
	exiting := func(cmd *exec.Cmd) {
		for _, hook := range hooks {
			if hook.exiting != nil {
				hook.exiting(cmd)
			}
		}
	}
	if cfg.CommandLog.Enabled {
		cmd := build()
		if err := check(); err != nil {
			return nil, err
		}
		tc, err := startTraced(cmd, cfg.CommandLogSetID, cmdLog.Exec, childStartHooks{started: started, exiting: exiting})
		if err == nil {
			return tc, nil
		}
		if cfg.CommandLog.Required {
			return nil, fmt.Errorf("exec tracing is required but could not start: %w", err)
		}
		// Carry on without the command log. Refusing the login over an audit
		// add-on that a kernel setting can veto is the worse trade -- but say so
		// in both streams, because a command log that is quietly absent is
		// indistinguishable from a session that ran no commands.
		Alertf(syslogWarning, "exec tracing unavailable, continuing without a command log: %v", err)
		cmdLog.Note("exec tracing unavailable: " + err.Error())
	}

	cmd := build()
	if err := check(); err != nil {
		return nil, err
	}
	if err := startWithInheritedLimit(cmd); err != nil {
		return nil, err
	}
	started(cmd)
	var beforeReap func()
	for _, hook := range hooks {
		if hook.exiting != nil {
			beforeReap = func() { exiting(cmd) }
			break
		}
	}
	return plainChild{cmd: cmd, beforeReap: beforeReap}, nil
}

// relayInput copies the user's keystrokes to the shell.
//
// It runs on its own goroutine and is deliberately never waited for. A read on
// the user's terminal blocks until they type, so waiting for it would keep the
// session alive after the shell has already exited -- the user would have to
// press a key to get their prompt back.
func relayInput(from io.Reader, to io.Writer, rec *Recorder) {
	if rec != nil {
		to = recordedOnly(to, rec)
	}
	go func() {
		buf := make([]byte, relayBufSize)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				// Record before forwarding: a keystroke that reaches the shell
				// but not the log is an audit gap, and the shell cannot act on
				// it any faster than we can note it.
				if rec != nil {
					rec.check(rec.TTYIn(buf[:n]))
				}
				if _, werr := to.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
}

// relayOutput copies the shell's output to the user's terminal, and drives
// session termination: it returns when the master reports EOF or EIO, which is
// what the kernel gives once the shell has exited and released the slave.
//
// Each chunk is recorded FIRST, then written to the user: a write can block for
// ever or fail, and what the shell produced must be in the record either way.
// The recorder only queues (see bufferedSink), so this costs no round trip.
//
// A terminal that can no longer be written to ends the writing, not the
// reading: what the shell still produces belongs in the record. lost, when not
// nil, is told about a failure that was not logsh's own doing.
func relayOutput(from *os.File, to io.Writer, rec *Recorder, lost func(error)) {
	if rec != nil && to != nil {
		to = shownOnly(to, rec)
	}
	buf := make([]byte, relayBufSize)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			if rec != nil {
				rec.check(rec.TTYOut(buf[:n]))
			}
			if to != nil {
				if _, werr := to.Write(buf[:n]); werr != nil {
					to = nil
					if lost != nil && !gaveUp(werr) {
						lost(werr)
					}
				}
			}
		}
		if err != nil {
			// EIO here is normal, not an error: it is how Linux reports that the
			// last slave descriptor closed because the shell exited.
			return
		}
	}
}

// watchWindowSize propagates terminal resizes to the inner pty and records them.
// The returned function stops the watcher.
func watchWindowSize(outer *os.File, pty *PTY, rec *Recorder) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)

	var once sync.Once
	done := make(chan struct{})

	go func() {
		for {
			select {
			case <-ch:
				size, err := GetWinSize(outer.Fd())
				if err != nil {
					continue
				}
				_ = pty.SetWinSize(size)
				if rec != nil {
					rec.check(rec.WinSize(size))
				}
			case <-done:
				return
			}
		}
	}()

	return func() {
		once.Do(func() {
			signal.Stop(ch)
			close(done)
		})
	}
}

// waitOutcome reaps the shell and translates its wait status.
//
// A shell killed by a signal reports 128+signum, which is the convention every
// other shell and every CI system already assumes. Reporting the raw signal
// number, or 0, would make `ssh host false` and a segfaulting command
// indistinguishable from success to anything reading the exit code.
func waitOutcome(cmd *exec.Cmd) Outcome {
	err := cmd.Wait()
	if err == nil {
		return Outcome{ExitCode: 0}
	}

	ee, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return Outcome{ExitCode: 1}
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	if !ok {
		return Outcome{ExitCode: ee.ExitCode()}
	}
	if ws.Signaled() {
		sig := ws.Signal()
		return Outcome{
			ExitCode:   128 + int(sig),
			Signal:     signalName(sig),
			CoreDumped: ws.CoreDump(),
		}
	}
	return Outcome{ExitCode: ws.ExitStatus()}
}
