//go:build unix

package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"syscall"
)

// errSessionBusy reports that a session directory already has a writer, either
// in this process or, going by the lock on its timing file, in another one.
var errSessionBusy = errors.New("session directory already has a writer")

// dirIdentity names a directory by what it is rather than by a path to it, so
// that two spellings of one directory cannot each be given a writer.
type dirIdentity struct{ dev, ino uint64 }

// sessionWriters holds the directories that have a writer in this process. The
// advisory lock alone is not enough: an event-only session has no timing file
// to lock.
var sessionWriters = struct {
	sync.Mutex
	held map[dirIdentity]bool
}{held: make(map[dirIdentity]bool)}

// beforeSessionLock is a seam for tests, nil otherwise. It runs just before a
// session's advisory lock is taken, the last moment at which another process can
// still change the session.
var beforeSessionLock func()

// writerClaim is the exclusive right to write one session directory. Every
// session holds one from before its first write until Close. The directory must
// stay open for as long as the claim is held, which keeps its identity from
// being given to another directory.
type writerClaim struct {
	id   dirIdentity
	lock *os.File // timing, open only to carry the advisory lock; may be nil
	once sync.Once
}

// claimSessionDir registers the caller as the only writer in this process of
// the directory root has open.
func claimSessionDir(root *os.Root) (*writerClaim, error) {
	info, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("failed to identify session directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("failed to identify session directory: no inode information")
	}
	id := dirIdentity{dev: uint64(stat.Dev), ino: uint64(stat.Ino)}

	sessionWriters.Lock()
	defer sessionWriters.Unlock()
	if sessionWriters.held[id] {
		return nil, errSessionBusy
	}
	sessionWriters.held[id] = true
	return &writerClaim{id: id}, nil
}

// claimNewSession claims the directory of a session that is about to be
// written from the start. createTiming is false for an event-only session,
// which has no timing file of its own but must still respect a locked one.
func claimNewSession(root *os.Root, perm os.FileMode, createTiming bool) (_ *writerClaim, retErr error) {
	claim, err := claimSessionDir(root)
	if err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, claim.release())
		}
	}()

	// A directory named by a template may be a re-used one, holding a completed
	// session whose timing file is read-only.
	before, statErr := root.Stat(fileTiming)
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		if !createTiming {
			return claim, nil
		}
	case statErr != nil:
		return nil, fmt.Errorf("failed to stat timing file: %w", statErr)
	}

	// No O_TRUNC: nothing may change before the lock is ours.
	timing, err := openSessionFileAt(root, fileTiming, os.O_WRONLY|os.O_CREATE, perm)
	if err != nil {
		return nil, fmt.Errorf("failed to open timing file for locking: %w", err)
	}
	if statErr == nil && before.Mode().Perm()&0200 == 0 {
		// openSessionFileAt had to add the write bit. Put the completion marker
		// back; the session truncates the file, if at all, only after this.
		if err := root.Chmod(fileTiming, before.Mode().Perm()); err != nil {
			return nil, errors.Join(fmt.Errorf("failed to restore timing file mode: %w", err), timing.Close())
		}
	}
	if err := claim.lockFile(timing); err != nil {
		return nil, err
	}
	return claim, nil
}

// lockFile takes the advisory lock on f, which keeps other processes out of the
// session. The claim owns f from here on, and closes it even on failure.
func (c *writerClaim) lockFile(f *os.File) error {
	if beforeSessionLock != nil {
		beforeSessionLock()
	}
	if err := lockExclusive(f); err != nil {
		return errors.Join(fmt.Errorf("failed to lock timing file: %w", err), f.Close())
	}
	c.lock = f
	return nil
}

// release gives the directory up. It is safe to call more than once.
func (c *writerClaim) release() error {
	var err error
	c.once.Do(func() {
		// The lock goes first, so that whoever claims the directory next
		// cannot find it still locked by us.
		if c.lock != nil {
			// Unlocked explicitly, not just by closing: the lock belongs to
			// the open file, which outlives this descriptor for as long as a
			// forked child has not yet reached exec.
			err = errors.Join(unlockFile(c.lock), c.lock.Close())
		}
		sessionWriters.Lock()
		defer sessionWriters.Unlock()
		delete(sessionWriters.held, c.id)
	})
	return err
}
