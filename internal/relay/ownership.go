// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/ownership.go
package relay

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// errJournalInUse reports that a journal already has an owner, in this process
// or another one.
var errJournalInUse = errors.New("relay journal is in use")

// errJournalReplaced reports that another file has taken a claimed journal's
// name while it was not locked.
var errJournalReplaced = errors.New("relay journal was replaced by another file")

// ownedJournals holds the key of every journal owned by this process. The key is
// the journal's path without FlushingSuffix, so it is the session UUID within
// one cache directory and stays the same across the flush rename.
var ownedJournals sync.Map

// journalClaim is the exclusive right to write, forward, rename or retire one
// journal. Everything in this package that does any of those holds one: a
// session from creation until its flush ends, and orphan recovery while it
// works on a file. It combines the in-process registry with an advisory lock on
// the journal, which keeps out a second daemon sharing the cache directory.
//
// A session waiting for the upstream gives up the lock and its descriptor
// (unlock), so that an outage does not use up the daemon's descriptors, and
// takes the lock again for each delivery attempt (relock). Within this daemon
// the registry entry, held throughout, is what refuses a restart or a second
// delivery of a waiting journal. A second daemon can take a waiting journal: it
// is kept from delivering it together with us by the lock each attempt holds,
// and relock then goes ahead only if the name still leads to the same file.
type journalClaim struct {
	key     string
	file    *os.File    // holds the flock, which follows the inode across renames; nil while unlocked
	info    os.FileInfo // identifies the claimed file
	release func()
}

// unlock gives up the file lock and keeps the registry entry.
func (c *journalClaim) unlock() {
	if c.file == nil {
		return
	}
	if err := c.file.Close(); err != nil {
		slog.Warn("Failed to release relay journal lock", "path", c.key, "error", err)
	}
	c.file = nil
}

// relock locks the claimed journal, found at path, again. It never blocks:
// errJournalInUse means another process has it, fs.ErrNotExist that path no
// longer names a file, errJournalReplaced that it names a different one.
func (c *journalClaim) relock(path string) error {
	f, err := lockJournal(path, 0)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("verify relay journal: %w", err), f.Close())
	}
	if !os.SameFile(c.info, info) {
		return errors.Join(fmt.Errorf("%w: %s", errJournalReplaced, path), f.Close())
	}
	c.file = f
	return nil
}

// journalGone reports whether err, from relock, means the journal at path is
// no longer this process's to deliver. A second daemon's recovery gives it the
// FlushingSuffix name while it tries and renames it back if it fails.
func journalGone(path string, err error) bool {
	if errors.Is(err, errJournalReplaced) {
		return true
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	for _, name := range []string{path + FlushingSuffix, path} {
		if _, statErr := os.Stat(name); !errors.Is(statErr, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// claimJournal takes ownership of the journal at path. flag is added to the open
// flags: os.O_CREATE for a new session, 0 everywhere else, where a journal that
// does not exist yields fs.ErrNotExist. A journal with an owner yields
// errJournalInUse. It never blocks.
func claimJournal(path string, flag int) (*journalClaim, error) {
	key := journalKey(path)
	if _, owned := ownedJournals.LoadOrStore(key, struct{}{}); owned {
		return nil, fmt.Errorf("%w: %s", errJournalInUse, path)
	}

	f, err := lockJournal(path, flag)
	if err != nil {
		ownedJournals.Delete(key)
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		ownedJournals.Delete(key)
		return nil, errors.Join(fmt.Errorf("stat relay journal: %w", err), f.Close())
	}

	c := &journalClaim{key: key, file: f, info: info}
	c.release = sync.OnceFunc(func() {
		// Unlock before leaving the registry, so the next owner in this
		// process does not find the lock still held.
		c.unlock()
		ownedJournals.Delete(c.key)
	})
	return c, nil
}

// journalKey identifies a journal within this process: its path without
// FlushingSuffix.
func journalKey(path string) string {
	return strings.TrimSuffix(filepath.Clean(path), FlushingSuffix)
}

func lockJournal(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|flag, 0600)
	if err != nil {
		return nil, fmt.Errorf("open relay journal: %w", err)
	}
	if err := lockOpenJournal(f, path); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// lockOpenJournal locks f, which was opened from path.
func lockOpenJournal(f *os.File, path string) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errJournalInUse
		}
		return fmt.Errorf("lock relay journal %s: %w", path, err)
	}

	// The previous owner may have retired or renamed the file between the open
	// and the lock, leaving this lock on a file that path no longer names.
	return checkStillNamed(f, path)
}

// checkStillNamed returns an error matching fs.ErrNotExist unless path still
// names the file f has open.
func checkStillNamed(f *os.File, path string) error {
	open, err := f.Stat()
	if err != nil {
		return fmt.Errorf("verify relay journal: %w", err)
	}
	named, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("verify relay journal: %w", err)
	}
	if !os.SameFile(open, named) {
		return fmt.Errorf("relay journal %s was replaced: %w", path, fs.ErrNotExist)
	}
	return nil
}
