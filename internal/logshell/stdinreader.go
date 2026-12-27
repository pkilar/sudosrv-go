// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/stdinreader.go
package logshell

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// errReadStopped is returned by stoppableReader once it has been told to stop.
var errReadStopped = errors.New("session input relay stopped")

// stoppableReader reads a captured session's standard input and can be told to
// give up while it is waiting for more.
//
// A relay that copies stdin has to outlive neither the child nor the session,
// but a read on the client's pipe blocks until the client sends something or
// hangs up, which it need never do. Closing the descriptor does not interrupt a
// blocking read, and O_NONBLOCK belongs to the open file description, which
// logsh shares with its parent -- and which, under sshd's default socket pairs,
// is the session's standard output as well. So the reader polls the source
// together with a private stop pipe and reads only when the source is ready. No
// flag on the source is touched, and pipes, sockets, terminals, devices and
// regular files all work alike (a socket cannot be reopened through /proc).
type stoppableReader struct {
	src  *os.File
	stop *os.File // read end; the reader gives up once the write end is closed
}

// Read implements io.Reader.
func (r stoppableReader) Read(p []byte) (int, error) {
	src, err := r.src.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("session input: %w", err)
	}
	stop, err := r.stop.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("session input stop pipe: %w", err)
	}
	// Control rather than Fd: it pins each descriptor for the duration, and it
	// leaves the file's blocking mode alone.
	var n int
	var readErr, stopErr error
	srcErr := src.Control(func(srcFD uintptr) {
		stopErr = stop.Control(func(stopFD uintptr) {
			n, readErr = readUnlessStopped(int(srcFD), int(stopFD), p)
		})
	})
	if err := errors.Join(srcErr, stopErr); err != nil {
		return 0, fmt.Errorf("session input: %w", err)
	}
	return n, readErr
}

func readUnlessStopped(src, stop int, p []byte) (int, error) {
	for {
		fds := []unix.PollFd{
			{Fd: int32(stop), Events: unix.POLLIN},
			{Fd: int32(src), Events: unix.POLLIN},
		}
		if _, err := unix.Poll(fds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, fmt.Errorf("poll session input: %w", err)
		}
		// Stop wins over pending input: nothing is left to hand it to.
		if fds[0].Revents != 0 {
			return 0, errReadStopped
		}
		if fds[1].Revents == 0 {
			continue
		}
		n, err := unix.Read(src, p)
		switch {
		case errors.Is(err, unix.EINTR), errors.Is(err, unix.EAGAIN):
			continue
		case err != nil:
			return 0, fmt.Errorf("read session input: %w", err)
		case n == 0:
			return 0, io.EOF
		}
		return n, nil
	}
}
