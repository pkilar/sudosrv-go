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

// ownedJournals holds the key of every journal owned by this process. The key is
// the journal's path without FlushingSuffix, so it is the session UUID within
// one cache directory and stays the same across the flush rename.
var ownedJournals sync.Map

// journalClaim is the exclusive right to write, forward, rename or retire one
// journal. Everything in this package that does any of those holds one: a
// session from creation until its flush ends, and orphan recovery while it
// works on a file. It combines the in-process registry with an advisory lock on
// the journal, which keeps out a second daemon sharing the cache directory.
type journalClaim struct {
	key     string
	file    *os.File // holds the flock; it follows the inode across renames
	release func()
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

	c := &journalClaim{key: key, file: f}
	c.release = sync.OnceFunc(func() {
		// Unlock before leaving the registry, so the next owner in this
		// process does not find the lock still held.
		if err := c.file.Close(); err != nil {
			slog.Warn("Failed to release relay journal lock", "path", path, "error", err)
		}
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
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errJournalInUse
		}
		return nil, errors.Join(fmt.Errorf("lock relay journal %s: %w", path, err), f.Close())
	}

	// The previous owner may have retired or renamed the file between the open
	// and the lock, leaving this lock on a file that path no longer names.
	if err := checkStillNamed(f, path); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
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
