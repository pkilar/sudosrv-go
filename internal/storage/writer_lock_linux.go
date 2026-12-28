package storage

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// lockExclusive takes a non-blocking exclusive lock on the whole of f, held
// until unlockFile or until f is closed.
//
// It is an open file description lock: it conflicts with the record lock that C
// sudo_logsrvd takes on a timing file with lockf(3), which flock(2) does not,
// and unlike that lock it is not dropped when an unrelated descriptor of the
// same file is closed.
func lockExclusive(f *os.File) error {
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
		return errSessionBusy
	}
	return err
}

// lockExclusiveWait takes the lock lockExclusive takes, waiting for whoever
// holds it. It excludes C's lockf(3) on the sequence file.
func lockExclusiveWait(f *os.File) error {
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	for {
		if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLKW, &lock); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// unlockFile drops the lock lockExclusive took on f.
func unlockFile(f *os.File) error {
	lock := unix.Flock_t{Type: unix.F_UNLCK, Whence: io.SeekStart}
	return unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock)
}
