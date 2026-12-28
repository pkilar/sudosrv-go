//go:build unix && !linux

package storage

import (
	"errors"
	"os"
	"syscall"
)

// lockExclusive takes a non-blocking exclusive lock on the whole of f, held
// until unlockFile or until f is closed. Open file description locks are Linux-only; flock(2) is
// the closest thing elsewhere.
func lockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return errSessionBusy
	}
	return err
}

// lockExclusiveWait takes the lock lockExclusive takes, waiting for whoever
// holds it.
func lockExclusiveWait(f *os.File) error {
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// unlockFile drops the lock lockExclusive took on f.
func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
