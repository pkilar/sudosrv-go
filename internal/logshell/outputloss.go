// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/outputloss.go
package logshell

import (
	"errors"
	"io"
	"log/syslog"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// What the session writes is recorded before it is offered to the user, and a
// write that fails never stops the reading of the session. But a session whose
// output reaches nobody is one its user can no longer see, and it is not left
// running: it is hung up, and the record says why.

// pendingLimit bounds how much is still taken into the record from a stream
// that is about to be closed. It is far more than a pipe holds.
const pendingLimit = 1 << 20

// gaveUp reports a write that logsh itself cut short, by a hangup or at
// certificate expiry. It says nothing about the user's output.
func gaveUp(err error) bool {
	return errors.Is(err, os.ErrClosed) || errors.Is(err, errWriteStopped)
}

// readerGone reports a write to a consumer that stopped reading, which without
// logsh is how a command learns that its output is no longer wanted.
func readerGone(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

// outputLost hangs the session up because its output could not be delivered,
// and puts that in the record.
func outputLost(hung *hangup, rec *Recorder, stream string, cause error) {
	reason := "session ended: writing its " + stream + " to the user failed: " + cause.Error()
	hung.begin(syscall.SIGHUP)
	expiryAuditf(syslog.LOG_ERR, "session_output_lost %s", reason)
	if err := rec.Alert(reason); err != nil {
		rec.check(err)
		expiryAuditf(syslog.LOG_ERR, "session_output_lost could not be recorded: %v", err)
	}
}

// relayStream records one captured output stream of a session with no terminal
// and passes it on to the user.
//
// A consumer that stopped reading costs the command a broken pipe, as it would
// without logsh; the session is hung up only if the command carries on. Any
// other failure hangs it up at once, and the stream is read to its end for the
// record.
func relayStream(dst io.Writer, src *os.File, hung *hangup, rec *Recorder, stream string) {
	record := func(b []byte) { rec.check(rec.Stream(stream, b)) }
	err := copyRecording(dst, src, record)
	switch {
	case err == nil || gaveUp(err):
	case readerGone(err):
		recordPending(src, record)
		hung.outputClosed(func() { outputLost(hung, rec, stream, err) })
	default:
		outputLost(hung, rec, stream, err)
		// Writing to io.Discard cannot fail.
		_ = copyRecording(io.Discard, src, record)
	}
}

// recordPending records what has already been written to the pipe src, without
// waiting for more.
func recordPending(src *os.File, record func([]byte)) {
	conn, err := src.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, relayBufSize)
	// A failure here means the descriptor was closed under us, which only
	// happens when the session is being abandoned.
	_ = conn.Control(func(fd uintptr) {
		for total := 0; total < pendingLimit; {
			// The read end of an os.Pipe is non-blocking.
			n, err := unix.Read(int(fd), buf)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if n <= 0 || err != nil {
				return
			}
			record(buf[:n])
			total += n
		}
	})
}
