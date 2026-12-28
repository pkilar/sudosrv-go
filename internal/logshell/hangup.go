// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/hangup.go
package logshell

import (
	"context"
	"errors"
	"io"
	"log/syslog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A recorder that dies takes the record with it: the ExitMessage is never sent,
// a journal is never delivered and later reads as corrupt, and certificate
// expiry goes unenforced. So the signals that end a login session do not end
// logsh. They hang the session up -- the child is told what a login shell would
// have been told -- and logsh stays to finish the record.
var (
	// hangupGrace is how long a hung-up child has to exit, and to let go of
	// the session's streams, before it is killed. A variable so tests can
	// shorten it.
	hangupGrace = 5 * time.Second

	// hangupDrain is how long the output of a killed session may still be read
	// before the streams are closed under whatever is holding them.
	hangupDrain = time.Second
)

// hangup is the pending or begun end of a session that somebody other than the
// child asked for.
//
// It is watched from before recording starts until the record is finalised. A
// signal that arrives at any point in between is held rather than acted on by
// the runtime.
type hangup struct {
	signals chan os.Signal
	began   chan struct{} // closed once sig is set
	quit    chan struct{}
	sig     syscall.Signal
	start   sync.Once
	wg      sync.WaitGroup

	// kill is closed once the session may not run a moment longer.
	kill     chan struct{}
	killOnce sync.Once

	// closed is closed once a consumer of the output has gone, after lingering
	// says what to do if the session outlives it.
	closed    chan struct{}
	lingering func()
	closeOnce sync.Once
}

// watchHangup starts holding the hangup signals. close releases them.
func watchHangup() *hangup {
	h := &hangup{
		signals: make(chan os.Signal, 1),
		began:   make(chan struct{}),
		quit:    make(chan struct{}),
		closed:  make(chan struct{}),
		kill:    make(chan struct{}),
	}
	signal.Notify(h.signals, interruptibleSignals...)
	h.wg.Go(func() {
		select {
		case s := <-h.signals:
			if sig, ok := s.(syscall.Signal); ok {
				h.begin(sig)
			}
		case <-h.quit:
		}
	})
	return h
}

// begin starts the hangup, as if sig had arrived. Only the first call counts.
func (h *hangup) begin(sig syscall.Signal) {
	h.start.Do(func() {
		h.sig = sig
		close(h.began)
	})
}

// killNow ends the session at once, as a hangup that waits for nothing: the
// child is killed before anything else is done. It is for a session that may
// not run unwatched, where only a child that cooperates would use a grace
// period.
func (h *hangup) killNow() {
	// First, so that whoever sees the hangup begun sees this too.
	h.killOnce.Do(func() { close(h.kill) })
	h.begin(syscall.SIGHUP)
}

// killing reports whether killNow has been called.
func (h *hangup) killing() bool {
	select {
	case <-h.kill:
		return true
	default:
		return false
	}
}

// outputClosed notes that a consumer of the session's output has stopped
// reading. A command normally dies of that; lingering is called, under
// supervise, if the session is still there when its grace is up.
func (h *hangup) outputClosed(lingering func()) {
	h.closeOnce.Do(func() {
		h.lingering = lingering
		close(h.closed)
	})
}

func (h *hangup) close() {
	signal.Stop(h.signals)
	close(h.quit)
	h.wg.Wait()
}

// signalled reports the signal that began the hangup, if one has.
func (h *hangup) signalled() (syscall.Signal, bool) {
	select {
	case <-h.began:
		return h.sig, true
	default:
		return 0, false
	}
}

// signalOutcome is what logsh itself reports for a session a signal ended: the
// conventional status of that signal, whatever the child made of the hangup.
// The record carries the child's own status.
func signalOutcome(sig syscall.Signal) Outcome {
	return Outcome{ExitCode: 128 + int(sig), Signal: signalName(sig)}
}

// hangupSteps is how one kind of session is ended. Each step is taken only if
// the one before it did not finish the session in time.
type hangupSteps struct {
	// deliver tells the child, and stops taking input from the user.
	deliver func(syscall.Signal)
	// forward passes on a signal that arrives after the first. Optional.
	forward func(os.Signal)
	// kill ends a child that did not act on the hangup.
	kill func()
	// abandon stops reading output that something still holds open.
	abandon func()
}

// supervise takes steps once the session is hung up. The returned function says
// that the output has been drained and the child collected; it returns when no
// step is running any more.
func (h *hangup) supervise(steps hangupSteps) (finished func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		closed := h.closed
		var lingered <-chan time.Time
		for waiting := true; waiting; {
			select {
			case <-h.began:
				waiting = false
			case <-done:
				return
			case <-closed:
				closed, lingered = nil, time.After(hangupGrace)
			case <-lingered:
				h.lingering()
			}
		}
		expiryAuditf(syslog.LOG_NOTICE, "session_hangup signal=%s: ending the recorded session", signalName(h.sig))
		// wait lets after pass, or until cut is closed, and reports false if the
		// session finished first.
		wait := func(after time.Duration, cut <-chan struct{}) bool {
			timer := time.NewTimer(after)
			defer timer.Stop()
			for {
				select {
				case <-done:
					return false
				case s := <-h.signals:
					if steps.forward != nil {
						steps.forward(s)
					}
				case <-cut:
					return true
				case <-timer.C:
					return true
				}
			}
		}
		// A child to be killed at once is killed before its input ends, which
		// it could otherwise act on.
		killed := h.killing()
		if killed {
			steps.kill()
		}
		steps.deliver(h.sig)
		if !killed {
			if !wait(hangupGrace, h.kill) {
				return
			}
			steps.kill()
		}
		if wait(hangupDrain, nil) {
			steps.abandon()
		}
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}

// sessionLeader identifies a started child for as long as logsh may need to
// signal it, however its status is collected.
type sessionLeader struct {
	pid    int
	pidfd  int // -1 when none could be opened
	exited bool
}

func openSessionLeader(pid int) sessionLeader {
	fd, err := openProcessFD(pid)
	if err != nil {
		// ESRCH: already gone and collected, which a traced child can be.
		return sessionLeader{pid: pid, pidfd: -1, exited: errors.Is(err, syscall.ESRCH)}
	}
	return sessionLeader{pid: pid, pidfd: fd}
}

func (l sessionLeader) close() {
	if l.pidfd >= 0 {
		_ = syscall.Close(l.pidfd)
	}
}

// running reports whether the child has not yet exited.
func (l sessionLeader) running() bool {
	if l.pidfd < 0 {
		return !l.exited
	}
	for {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(l.pidfd), Events: unix.POLLIN}}, 0)
		if !errors.Is(err, unix.EINTR) {
			return n == 0
		}
	}
}

// unreaped reports whether the PID, and so the process group number, still
// belongs to this child and cannot have been given to another.
func (l sessionLeader) unreaped() bool {
	if l.pidfd < 0 {
		return !l.exited
	}
	return processFDID(l.pidfd) == l.pid
}

// hangupTerminal does to a child on its own pseudo-terminal what losing the
// terminal would: SIGHUP, then SIGCONT so that a stopped job receives it, to
// the shell's process group and to the group in the foreground. The terminal
// itself stays open, so that what they write on the way out is still read.
func (l sessionLeader) hangupTerminal(pty *PTY) {
	var groups []int
	if l.unreaped() {
		groups = append(groups, l.pid)
	}
	if conn, err := pty.Master.SyscallConn(); err == nil {
		_ = conn.Control(func(fd uintptr) {
			if fg, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP); err == nil && fg > 1 && fg != l.pid {
				groups = append(groups, fg)
			}
		})
	}
	for _, group := range groups {
		// ESRCH only: the group emptied in the meantime.
		_ = syscall.Kill(-group, syscall.SIGHUP)
		_ = syscall.Kill(-group, syscall.SIGCONT)
	}
}

// killSession ends every process of the session a still-running leader heads,
// by the same freeze-then-kill that certificate expiry uses. A leader that has
// already exited is left alone: what it left behind is treated as after any
// logout.
func (l sessionLeader) killSession(serial uint64) {
	if !l.running() {
		return
	}
	if l.pidfd >= 0 {
		pins := newSessionPins(l.pid)
		defer pins.close()
		report := pins.terminate(serial, l.pidfd)
		if report.signalled > 0 {
			expiryAuditf(syslog.LOG_WARNING, "session_hangup_killed sid=%d processes=%d: they ignored the hangup",
				report.sid, report.signalled)
			return
		}
	}
	if l.unreaped() {
		_ = syscall.Kill(-l.pid, syscall.SIGKILL)
	}
}

// interruptibleOutput is sessionOutput for a stream the relay must be able to
// give up on when the session is hung up, since a user who has gone may never
// read again. A stream that cannot be reopened for that is still written to,
// unless certificate expiry depends on interrupting it.
func interruptibleOutput(f *os.File, required bool, owned *[]*os.File) (io.Writer, error) {
	out, err := sessionOutput(f, true, owned)
	if err == nil || required {
		return out, err
	}
	return sessionOutput(f, false, owned)
}

// recordUnstarted closes the record of a session that was hung up before there
// was a child to hang up.
func recordUnstarted(ctx context.Context, rec *Recorder, cmdLog *CommandLog, sig syscall.Signal) (Outcome, error) {
	outcome := signalOutcome(sig)
	cmdLog.End(outcome)
	return rec.conclude(outcome, rec.Exit(ctx, outcome.ExitCode, outcome.Signal, false))
}
