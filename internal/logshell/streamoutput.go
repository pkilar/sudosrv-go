// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/streamoutput.go
package logshell

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// errWriteStopped is returned by stoppableSocketWriter once it has been told to
// stop.
var errWriteStopped = errors.New("session output relay stopped")

// sessionOutput returns what the relay writes one of the session's captured
// output streams to. Descriptors it opens are added to owned; closing them ends
// a write that interruptible asks to be able to cut short.
//
// The relay never writes to descriptor 1 or 2 itself. The Go runtime kills the
// process on a broken pipe there, so `lsh -c yes | head -1` would take the
// recorder down, and the exit record with it. Through any other descriptor the
// write merely fails, the relay closes the child's pipe, and the child meets
// the broken pipe it would have met without logsh. No signal disposition is
// touched, so the child inherits the ones logsh was given.
func sessionOutput(f *os.File, interruptible bool, owned *[]*os.File) (io.Writer, error) {
	if f == nil {
		return f, nil
	}
	st, err := f.Stat()
	if err != nil {
		// A stream the caller closed. Every write fails, which is no reason to
		// refuse the session: under fail_open that would run it unrecorded.
		return f, nil
	}
	// sshd's default. A socket can be neither reopened through /proc nor made
	// non-blocking without changing it for everyone who shares it.
	if st.Mode()&os.ModeSocket != 0 {
		stopR, stopW, err := os.Pipe()
		if err != nil {
			return nil, fmt.Errorf("session output stop pipe: %w", err)
		}
		// The write end first: closing the read end waits for a blocked writer
		// to return, and closing the write end is what makes it.
		*owned = append(*owned, stopW, stopR)
		return stoppableSocketWriter{dst: f, stop: stopR}, nil
	}
	if interruptible {
		view, err := expiryFile(f, os.O_WRONLY, owned)
		if err != nil || view != f {
			return view, err
		}
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("session output: %w", err)
	}
	fd := -1
	var dupErr error
	if err := raw.Control(func(src uintptr) {
		fd, dupErr = unix.FcntlInt(src, unix.F_DUPFD_CLOEXEC, 3)
	}); err != nil {
		return nil, fmt.Errorf("session output: %w", err)
	}
	if dupErr != nil {
		return nil, fmt.Errorf("duplicate session output: %w", dupErr)
	}
	dup := os.NewFile(uintptr(fd), f.Name())
	*owned = append(*owned, dup)
	return dup, nil
}

// stoppableSocketWriter writes to a socket, waiting for room in poll rather than
// in the write, so that closing the stop pipe releases a writer whose peer has
// stopped reading. A broken pipe is reported as an error, never as a signal, and
// no flag on the socket is changed.
type stoppableSocketWriter struct {
	dst  *os.File
	stop *os.File // read end; the writer gives up once the write end is closed
}

// Write implements io.Writer.
func (w stoppableSocketWriter) Write(p []byte) (int, error) {
	dst, err := w.dst.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("session output: %w", err)
	}
	stop, err := w.stop.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("session output stop pipe: %w", err)
	}
	var n int
	var writeErr, stopErr error
	dstErr := dst.Control(func(dstFD uintptr) {
		stopErr = stop.Control(func(stopFD uintptr) {
			n, writeErr = sendUnlessStopped(int(dstFD), int(stopFD), p)
		})
	})
	if err := errors.Join(dstErr, stopErr); err != nil {
		return n, fmt.Errorf("session output: %w", err)
	}
	return n, writeErr
}

func sendUnlessStopped(dst, stop int, p []byte) (int, error) {
	written := 0
	for written < len(p) {
		fds := []unix.PollFd{
			{Fd: int32(stop), Events: unix.POLLIN},
			{Fd: int32(dst), Events: unix.POLLOUT},
		}
		if _, err := unix.Poll(fds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return written, fmt.Errorf("poll session output: %w", err)
		}
		if fds[0].Revents != 0 {
			return written, errWriteStopped
		}
		if fds[1].Revents == 0 {
			continue
		}
		n, err := unix.SendmsgN(dst, p[written:], nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		switch {
		case errors.Is(err, unix.EINTR), errors.Is(err, unix.EAGAIN):
			continue
		case err != nil:
			return written, fmt.Errorf("write session output: %w", err)
		}
		written += n
	}
	return written, nil
}
