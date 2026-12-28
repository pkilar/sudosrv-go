// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/nonint.go
package logshell

import (
	"context"
	"errors"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"os/signal"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
	"time"
)

// StdIO is the process's three standard streams.
//
// They are *os.File rather than io.Reader/Writer for a reason that matters to
// scp: when os/exec is handed an *os.File it passes the descriptor straight to
// the child, but given any other Reader or Writer it inserts a pipe and a
// copying goroutine. On the pass-through path -- routed file transfers, and
// streams the configuration leaves unrecorded -- that copy would put a
// userspace round trip in the middle of every transfer on the host.
type StdIO struct {
	In, Out, Err *os.File
}

// StdStreams is the production StdIO.
func StdStreams() StdIO { return StdIO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr} }

// RunSpec is one session to run: which program, how it was invoked, the streams
// to attach to it, and the command log the session is recorded against.
//
// It is shared by BOTH recorders. It began as the non-interactive path's value
// and kept that name; RunRecorded takes it too, so that the login-shell and
// forced-command entry points can hand either recorder the same thing.
//
// These fields travel together through every entry point in this package --
// the recorders differ only in the nesting and capture decisions layered on
// top -- so they are passed as one value rather than threaded individually.
//
// The zero value is not usable, and the fields do not fail alike: a missing
// Config panics on entry, while a missing Std is accepted and records the wrong
// thing. Positional arguments used to oblige the caller to name all of them; a
// struct does not, so which is which is written down per field.
type RunSpec struct {
	Lease       *SessionLease
	renewSocket string

	// ExpiryDeadline forcibly ends the supervised session at this instant.
	// Zero preserves the ordinary session lifetime.
	ExpiryDeadline time.Time

	// Config is required. RunNonInteractive dereferences it on entry, to decide
	// whether any stream is being captured.
	Config *Config

	// Unrecorded reports that the force_command route which matched has
	// record: false, so the streams of a session with no terminal are not
	// recorded. The zero value records.
	Unrecorded bool

	// Invocation is argv[0] and the arguments handed through to the shell. Its
	// zero value is legitimate -- that is a shell started with no arguments.
	Invocation Invocation

	// ShellPath is required: the resolved shell to exec.
	ShellPath string

	// Std is required, and is the one field whose absence does not announce
	// itself. (*os.File).Fd reports ^uintptr(0) rather than panicking on a nil
	// file, and os/exec hands the child /dev/null for a nil stream, so a zero
	// Std yields a session recorded against the wrong terminal instead of a
	// crash.
	Std StdIO

	// CmdLog is optional. SessionID, Bind and End are each nil-safe, which is
	// what lets the tests here record a session with no command log open.
	CmdLog *CommandLog

	// Info is what sshd told us about this session: the credential that
	// authenticated it, the client's requested command, the source address.
	// Neither its zero value nor a PolicyOnly value stamps anything into the
	// record: the login-shell path passes PolicyOnly, so its credential --
	// read from an environment the user controls -- can still drive certificate
	// expiry and renewal but never names who ran the session.
	Info SessionInfo

	// EnvShell is the value to publish as $SHELL, or "" to leave the inherited
	// value alone.
	//
	// It is NOT simply ShellPath. A forced-command route may exec something that
	// is not a shell at all -- sftp-server, rrsync -- and publishing
	// SHELL=/usr/lib/ssh/sftp-server to it would be a lie that scripts read.
	//
	// Like Std, this is a field whose absence does not announce itself: leaving
	// it empty on a shell session silently stops $SHELL being corrected, which
	// is the bug PrepareEnv exists to prevent. Set it whenever ShellPath is a
	// shell.
	EnvShell string
}

// streamCapture says which of a session's non-tty streams are recorded.
type streamCapture struct{ stdin, stdout, stderr bool }

// any reports whether anything is captured. When nothing is, the session is
// recorded as metadata only.
func (s streamCapture) any() bool { return s.stdin || s.stdout || s.stderr }

// capturedStreams applies the configuration to this session.
func (spec RunSpec) capturedStreams() streamCapture {
	// A route that sets its streams aside is more particular than the
	// settings for all sessions, so it comes first.
	if spec.Unrecorded {
		return streamCapture{}
	}
	record := func(setting *bool) bool { return setting == nil || *setting }
	cfg := spec.Config
	return streamCapture{stdin: record(cfg.LogStdin), stdout: record(cfg.LogStdout), stderr: record(cfg.LogStderr)}
}

// RunNonInteractive runs the shell with no pseudo-terminal: `ssh host cmd`,
// `ssh -T host`, scp, rsync, git-over-ssh.
//
// A shell with no terminal is still a shell -- it reads commands from stdin or
// from -c -- so by default stdin, stdout and stderr are all recorded. Each is
// relayed through logsh byte for byte, with end-of-file passed on and the
// producer held back when the consumer or the log server is slow.
//
// A command matched by a force_command route is recorded the same way. A route
// with record: false (spec.Unrecorded) is recorded as METADATA ONLY -- who ran
// what, when, and how it exited -- with the streams passed through untouched,
// so a 10 GB transfer does not produce a 10 GB transcript.
func RunNonInteractive(ctx context.Context, spec RunSpec) (Outcome, error) {
	return runPassthrough(ctx, spec,
		Nesting{SudoUID: -1, SudoGID: -1}, spec.capturedStreams())
}

// RunMetadataOnly runs the shell with its streams passed straight through and
// only a metadata record kept: who, what, when, and how it exited.
//
// This is the nested case. Something above us -- sudo, or another logsh -- is
// already carrying the transcript, so allocating a second pseudo-terminal to
// capture the same bytes buys nothing and costs a layer. Passing the terminal
// through untouched also means the raw-mode keystroke-timing regression is not
// stacked a second time.
//
// It keeps a record rather than exec'ing straight through so that a nested
// session is still visible as a fact -- with both session UUIDs, so it joins to
// whatever the outer recorder stored.
// With certificate expiry enabled, interactive sessions use a private terminal
// for job control and teardown while still omitting the transcript.
func RunMetadataOnly(ctx context.Context, spec RunSpec, nesting Nesting) (Outcome, error) {
	if !spec.ExpiryDeadline.IsZero() && spec.Std.In != nil && IsTerminal(spec.Std.In.Fd()) {
		// A separate controlling terminal preserves shell job control while giving
		// the expiry supervisor a session that it can terminate independently.
		cfg := *spec.Config
		cfg.LogTTYIn, cfg.LogTTYOut = false, false
		spec.Config = &cfg
		return runRecorded(ctx, spec, TerminalIO{In: spec.Std.In, Out: spec.Std.Out}, &nesting)
	}
	return runPassthrough(ctx, spec, nesting, streamCapture{})
}

func runPassthrough(ctx context.Context, spec RunSpec, nesting Nesting, capture streamCapture) (outcome Outcome, err error) {
	// Held until the record is finalised. See holdFileSizeLimit.
	defer holdFileSizeLimit()()
	// Held from before there is a record until it is finalised. See hangup.
	hung := watchHangup()
	defer hung.close()
	defer func() {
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
	argv0 := ChildArgv0(spec.ShellPath, spec.Invocation.LoginShell)
	argv := append([]string{argv0}, spec.Invocation.Args...)

	// A nested interactive session has a real terminal even though logsh did not
	// allocate one; naming it is what lets this record be lined up against the
	// enclosing recorder's.
	meta := CollectMeta(TTYNameOf(spec.Std.In.Fd()), WinSize{}, spec.ShellPath, argv)
	meta.SessionID = spec.CmdLog.SessionID()
	meta.ApplyNesting(nesting)
	meta.ApplyAuthInfo(spec.Info, spec.Config.StripCertRealms)

	rec, err := StartEventRecorder(ctx, spec.Config, meta, capture.any())
	if err != nil {
		return Outcome{}, unavailable(err)
	}
	defer rec.release()

	spec.CmdLog.Bind(meta, rec.LogID())

	// Answer a logsh started inside this session that asks whether it is being
	// recorded.
	var beacon *recorderBeacon
	if capture.any() {
		beacon = startRecorderBeacon(meta.SessionID)
	}
	defer beacon.close()
	stopGuard := guardRecording(rec, spec.Config, hung, beacon, spec.Std.Err)
	defer stopGuard()

	var wg sync.WaitGroup
	var pipes streamPipes
	var cmd *exec.Cmd
	var wireErr error
	var ownGroup bool

	build := func() *exec.Cmd {
		// Any previous attempt's pipes are spent along with its exec.Cmd, so the
		// streams are rewired per attempt rather than shared.
		closeAll(pipes.child)
		closeAll(pipes.drains)
		cmd = exec.Command(spec.ShellPath) // #nosec G204 -- see .golangci.yml; allowlisted by ResolveShell
		cmd.Args = argv
		cmd.Env = spec.childEnv(WithSessionEnv(PrepareEnv(UserEnvironment(), spec.EnvShell), spec.CmdLog.SessionID()))
		ownGroup = spec.groupChild(cmd)
		pipes, wireErr = spec.wireStreams(cmd, rec, capture, hung)
		beacon.cover(pipes.input, pipes.output)
		return cmd
	}

	// Hung up while recording was being set up: start nothing.
	if sig, ok := hung.signalled(); ok {
		return recordUnstarted(ctx, rec, spec.CmdLog, sig)
	}

	child, stopExpiry, err := startSessionChild(build, spec, func() { closeAll(pipes.drains) }, func() error { return wireErr })
	if err != nil {
		closeAll(pipes.child)
		closeAll(pipes.drains)
		return Outcome{}, unavailable(err)
	}
	defer stopExpiry()
	defer func() { closeAll(pipes.drains) }()
	// Drop the parent's copies of the child's pipe ends, or the copying
	// goroutines never see EOF and the wait below never returns.
	closeAll(pipes.child)
	// Only now that a child exists. A start that has to be retried (exec
	// tracing refused, then run plainly) rebuilds the pipes, and a copier left
	// over from the abandoned attempt would take input away from the real one.
	for _, copier := range pipes.copiers {
		wg.Go(copier)
	}

	leader := openSessionLeader(cmd.Process.Pid)
	defer leader.close()
	// There is no terminal to hang up: the child is sent the signal itself, and
	// its input ends as it would if the client had gone.
	forward := func(sig os.Signal) {
		// A child in a group of its own no longer receives what is sent to
		// logsh's, so what logsh passes on goes to the whole of it.
		if s, ok := sig.(syscall.Signal); ok && ownGroup && leader.unreaped() {
			_ = syscall.Kill(-leader.pid, s)
			return
		}
		_ = cmd.Process.Signal(sig)
	}
	finished := hung.supervise(hangupSteps{
		deliver: func(sig syscall.Signal) {
			forward(sig)
			closeAll(pipes.stdin)
		},
		forward: forward,
		kill: func() {
			// Certificate expiry gives the child a session of its own, which is
			// then ended as a whole. Otherwise it shares logsh's process group
			// and only the child itself can safely be killed.
			switch {
			case !spec.ExpiryDeadline.IsZero():
				leader.killSession(spec.Info.Auth.Serial)
			case hung.killing():
				leader.killCommand(ownGroup)
			case leader.running():
				expiryAuditf(syslog.LOG_WARNING, "session_hangup_killed pid=%d: it ignored the hangup", leader.pid)
				_ = cmd.Process.Kill()
			}
		},
		abandon: func() { closeAll(pipes.drains) },
	})
	defer finished()

	outcome = child.Wait()
	// The session is over when the child is, whether or not the client ever
	// closes its end of stdin.
	closeAll(pipes.stdin)
	wg.Wait()
	stopGuard()
	finished()
	sig, hungUp := hung.signalled()
	stopExpiry()
	spec.CmdLog.End(outcome)

	err = rec.Exit(ctx, outcome.ExitCode, outcome.Signal, outcome.CoreDumped)
	if hungUp {
		outcome = signalOutcome(sig)
	}
	return rec.conclude(outcome, err)
}

// streamPipes is what relaying the captured streams of one child takes.
type streamPipes struct {
	child   []*os.File // parent's copies of child ends, closed after start
	drains  []*os.File // owned relay descriptors, interrupted at expiry
	stdin   []*os.File // input relay, stopped when the child exits
	copiers []func()   // one per captured stream, run once the child has started

	input, output []*os.File // the child's ends of the recorded streams
}

// wireStreams connects the child's three streams, teeing the ones being
// recorded. Nothing is copied until the caller runs the returned copiers.
func (spec RunSpec) wireStreams(cmd *exec.Cmd, rec *Recorder, capture streamCapture, hung *hangup) (streamPipes, error) {
	var pipes streamPipes

	// Pass-through is the default and the fast path: handing os/exec the real
	// *os.File means the child inherits the descriptor with no copy at all.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = spec.Std.In, spec.Std.Out, spec.Std.Err

	if capture.stdin {
		pr, pw, err := os.Pipe()
		if err != nil {
			return pipes, err
		}
		pipes.child = append(pipes.child, pr)
		pipes.drains = append(pipes.drains, pw)
		pipes.stdin = append(pipes.stdin, pw)
		cmd.Stdin = pr
		pipes.input = append(pipes.input, pr)
		stopR, stopW, err := os.Pipe()
		if err != nil {
			return pipes, err
		}
		// Closing stopW is what wakes a reader waiting on a silent client. It
		// must be closed first: closing stopR waits for that reader to return.
		pipes.drains = append(pipes.drains, stopW, stopR)
		pipes.stdin = append(pipes.stdin, stopW)
		input := stoppableReader{src: spec.Std.In, stop: stopR}
		pipes.copiers = append(pipes.copiers, func() {
			// A write fails when the command closes its input, which is its
			// right; nothing more can reach it.
			err := copyRecording(recordedOnly(pw, rec), input, func(b []byte) { rec.check(rec.Stream("stdin", b)) })
			// Closing the pipe of a session that is cut off would read as the
			// end of the input, and could let a script go on before it is
			// killed. It is closed with the other relay descriptors, once the
			// child has been collected or killed.
			if errors.Is(err, errNotRecording) || rec.cutOff() {
				_, _ = io.Copy(io.Discard, input)
				return
			}
			_ = pw.Close()
		})
	}
	if capture.stdout {
		pr, pw, err := os.Pipe()
		if err != nil {
			return pipes, err
		}
		pipes.drains = append(pipes.drains, pr)
		cmd.Stdout = pw
		pipes.child = append(pipes.child, pw)
		pipes.output = append(pipes.output, pw)
		output, err := interruptibleOutput(spec.Std.Out, !spec.ExpiryDeadline.IsZero(), &pipes.drains)
		if err != nil {
			return pipes, err
		}
		pipes.copiers = append(pipes.copiers, func() {
			defer func() { _ = pr.Close() }()
			relayStream(shownOnly(output, rec), pr, hung, rec, "stdout")
		})
	}
	if capture.stderr {
		pr, pw, err := os.Pipe()
		if err != nil {
			return pipes, err
		}
		pipes.drains = append(pipes.drains, pr)
		cmd.Stderr = pw
		pipes.child = append(pipes.child, pw)
		pipes.output = append(pipes.output, pw)
		output, err := interruptibleOutput(spec.Std.Err, !spec.ExpiryDeadline.IsZero(), &pipes.drains)
		if err != nil {
			return pipes, err
		}
		pipes.copiers = append(pipes.copiers, func() {
			defer func() { _ = pr.Close() }()
			relayStream(shownOnly(output, rec), pr, hung, rec, "stderr")
		})
	}
	return pipes, nil
}

func closeAll(fs []*os.File) {
	for _, f := range fs {
		_ = f.Close()
	}
}

// copyRecording copies src to dst, handing each chunk to record on the way.
//
// Recording comes first. The write can fail after delivering part of the chunk
// -- the reader went away, or the session ended and interrupted it -- and what
// was delivered must not be missing from the record.
//
// It returns the error of a failed write, and nil when src ended or could not
// be read.
func copyRecording(dst io.Writer, src io.Reader, record func([]byte)) error {
	buf := make([]byte, relayBufSize)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			record(buf[:n])
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return nil
		}
	}
}

// StartEventRecorder opens a sink for a non-interactive session.
//
// expect_iobufs is set only when a stream is actually being captured. With it
// false the server stores a metadata-only record and -- crucially -- sends no
// reply at all, neither a log id nor a commit point. The sinks know not to wait;
// see streamSink.expectAck.
func StartEventRecorder(ctx context.Context, cfg *Config, meta SessionMeta, expectIobufs bool) (*Recorder, error) {
	sink, err := OpenSink(ctx, cfg)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime:   timeSpec(now),
		InfoMsgs:     meta.InfoMessages(),
		ExpectIobufs: expectIobufs,
	}}}

	logID, err := sink.Start(ctx, accept)
	if err != nil {
		_ = sink.Close()
		return nil, err
	}
	return newRecorder(sink, cfg, now, logID, accept), nil
}

// Stream records a buffer on one of the non-tty streams.
func (r *Recorder) Stream(name string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	buf := append([]byte(nil), data...)
	return r.send(func(d *pb.TimeSpec) *pb.ClientMessage {
		io := &pb.IoBuffer{Delay: d, Data: buf}
		switch name {
		case "stdin":
			return &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: io}}
		case "stdout":
			return &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: io}}
		default:
			return &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: io}}
		}
	})
}

// interruptibleSignals are the ones that end a session: recording hangs the
// session up on them (see hangup), and an unrecorded supervised one forwards
// them to its child.
//
// There is no pty here, so there is no tty driver to turn a ^C into a signal for
// the child: logsh is simply another process in the same process group, and
// whatever kills it must be passed along by hand. Without this, `ssh host
// 'long-running'` interrupted from the client would leave the command running on
// the server after the connection dropped.
var interruptibleSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// forwardSignals relays termination signals to the child. The returned function
// stops the relay.
func forwardSignals(cmd *exec.Cmd) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, interruptibleSignals...)
	done := make(chan struct{})
	var once sync.Once

	go func() {
		for {
			select {
			case sig := <-ch:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()

	return func() { once.Do(func() { signal.Stop(ch); close(done) }) }
}
