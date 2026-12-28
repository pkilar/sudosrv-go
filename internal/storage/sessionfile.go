// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/sessionfile.go

//go:build unix

// This file holds how session directories and the files in them are created and
// opened. Somebody who can write the log tree can plant anything under a name
// the server is about to use, so neither is opened on trust.

package storage

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"sudosrv/internal/config"
)

var (
	errNotRegularFile = errors.New("not a regular file")
	errNotDirectory   = errors.New("not a directory")
	errReplaced       = errors.New("replaced while it was being opened")
)

// sessionBase returns the directory that the new session directory dir must
// resolve inside: log_directory, or, for a template that leads elsewhere, the
// part of iolog_dir that the operator wrote out, before its first escape. What
// follows it is built from values clients send.
func sessionBase(cfg *config.LocalStorageConfig, dir string) (string, error) {
	within, err := pathWithinBase(cfg.LogDirectory, dir)
	if err != nil {
		return "", fmt.Errorf("failed to locate %s under %s: %w", dir, cfg.LogDirectory, err)
	}
	if within {
		return cfg.LogDirectory, nil
	}
	literal := cfg.IologDir
	if i := strings.IndexByte(literal, '%'); i >= 0 {
		literal = literal[:strings.LastIndexByte(literal[:i], '/')+1]
	}
	return filepath.Clean(literal), nil
}

// inBase calls fn with base pinned and path relative to it. base is followed
// as the operator set it up. Nothing fn does through the root can leave it:
// a symlink on the way that leads out of base is an error.
func inBase(base, path string, fn func(root *os.Root, rel string) error) (retErr error) {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return fmt.Errorf("failed to locate %s under %s: %w", path, base, err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", base, err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	if err := fn(root, rel); err != nil {
		return fmt.Errorf("under %s: %w", base, err)
	}
	return nil
}

// mkdirAllUnder creates path, and whatever is missing above it, inside base.
func mkdirAllUnder(base, path string, perm os.FileMode) error {
	if err := os.MkdirAll(base, perm); err != nil {
		return err
	}
	return inBase(base, path, func(root *os.Root, rel string) error {
		return root.MkdirAll(rel, perm.Perm())
	})
}

// mkdirUnder creates the directory path inside base. Like os.Mkdir it fails if
// anything, a symlink included, is already there.
func mkdirUnder(base, path string, perm os.FileMode) error {
	return inBase(base, path, func(root *os.Root, rel string) error {
		return root.Mkdir(rel, perm.Perm())
	})
}

// beforeSessionRootOpen is a seam for tests, nil otherwise. It runs between
// examining a session directory and opening it.
var beforeSessionRootOpen func()

// openSessionRoot pins the session directory dir, which must resolve inside
// base. Every file operation in the session is relative to the returned
// descriptor, so renaming or swapping any component of dir afterwards cannot
// redirect a later write.
//
// base itself may be reached through symlinks, and so may dir through symlinks
// that stay inside base. A symlink that leads out of base is refused, as is an
// absolute one, and so is a symlink in the place of dir.
//
// A root does not refuse a symlink that stays inside it, so the files in the
// directory are opened with openFileAt.
func openSessionRoot(base, dir string) (session *os.Root, _ error) {
	err := inBase(base, dir, func(root *os.Root, rel string) (retErr error) {
		if rel == "." {
			var err error
			session, err = root.OpenRoot(rel)
			return err
		}
		before, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if !before.IsDir() {
			return fmt.Errorf("%s: %w", rel, errNotDirectory)
		}
		if beforeSessionRootOpen != nil {
			beforeSessionRootOpen()
		}
		opened, err := root.OpenRoot(rel)
		if err != nil {
			return err
		}
		defer func() {
			if retErr != nil {
				retErr = errors.Join(retErr, opened.Close())
			}
		}()
		after, err := opened.Stat(".")
		if err != nil {
			return err
		}
		if !os.SameFile(before, after) {
			return fmt.Errorf("%s: %w", rel, errReplaced)
		}
		session = opened
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to pin session directory %s: %w", dir, err)
	}
	return session, nil
}

// statFileAt describes the file name in the session directory, which must be a
// regular file if it is there at all.
func statFileAt(root *os.Root, name string) (fs.FileInfo, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	switch {
	case info.IsDir():
		return nil, fmt.Errorf("%s: %w: %w", name, errNotRegularFile, syscall.EISDIR)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s: %w", name, errNotRegularFile)
	}
	return info, nil
}

// openFileAt opens the session file name, a single path component. Every
// session file is opened through it: os.Root follows a symlink that stays
// inside the session directory, even with O_NOFOLLOW, so one planted under a
// name could turn one session file into another.
//
// A file that is there must be a regular file, and the one opened must be the
// one examined. A missing one is created, if flag has O_CREATE, with O_EXCL.
// O_TRUNC takes effect only once the file has passed, and nothing else in flag
// changes a file.
func openFileAt(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	return openExaminedFile(root, name, flag, perm, nil)
}

// openExaminedFile is openFileAt with a seam for tests: beforeOpen, if not nil,
// runs between examining the name and opening it.
func openExaminedFile(root *os.Root, name string, flag int, perm os.FileMode, beforeOpen func()) (_ *os.File, retErr error) {
	truncate := flag&os.O_TRUNC != 0
	// O_NONBLOCK so that a FIFO put there after the examination cannot block.
	flag = flag&^os.O_TRUNC | syscall.O_NONBLOCK

	before, err := statFileAt(root, name)
	if beforeOpen != nil {
		beforeOpen()
	}
	if errors.Is(err, fs.ErrNotExist) && flag&os.O_CREATE != 0 {
		return root.OpenFile(name, flag|os.O_EXCL, perm)
	}
	if err != nil {
		return nil, err
	}

	f, err := root.OpenFile(name, flag&^os.O_CREATE, perm)
	if err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, f.Close())
		}
	}()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("%s: %w", name, errReplaced)
	}
	if truncate {
		if err := f.Truncate(0); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// readFileAt returns the content of the session file name.
func readFileAt(root *os.Root, name string) (_ []byte, retErr error) {
	f, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	return io.ReadAll(f)
}

// chmodFileAt sets the mode of the session file name, on the file itself
// rather than on whatever the name has come to lead to.
func chmodFileAt(root *os.Root, name string, mode os.FileMode) (retErr error) {
	f, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	return f.Chmod(mode)
}

// syncHandle commits an open file or directory to disk. It is a variable for
// tests.
var syncHandle = (*os.File).Sync

// syncPath commits the file or directory at path to disk.
func syncPath(path string) (retErr error) {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	return syncHandle(f)
}

// syncFileAt commits the session file name to disk.
func syncFileAt(root *os.Root, name string) (retErr error) {
	f, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	return syncHandle(f)
}

// existingDir returns path, or the closest directory above it that exists.
func existingDir(path string) (string, error) {
	path = filepath.Clean(path)
	for {
		_, err := os.Stat(path)
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(path) == path {
			return "", fmt.Errorf("failed to examine %s: %w", path, err)
		}
		path = filepath.Dir(path)
	}
}

// syncDirsUpTo syncs every directory from the parent of dir up to top, so that
// the names leading to dir are on disk. Directories that were there already are
// synced too: another session may have only just made them.
func syncDirsUpTo(top, dir string) error {
	top, dir = filepath.Clean(top), filepath.Clean(dir)
	for dir != top && filepath.Dir(dir) != dir {
		dir = filepath.Dir(dir)
		if err := syncPath(dir); err != nil {
			return fmt.Errorf("failed to sync directory %s: %w", dir, err)
		}
	}
	return nil
}
