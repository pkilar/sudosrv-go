// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spooltrust.go
package logshell

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// untrustedSpool is checkSpool's finding against a spool, as opposed to its
// failure to look at one.
type untrustedSpool struct{ error }

// spoolCaller and spoolHostOwner are variables so that tests can be somebody
// else, and can say who owns the directories of the host they run on.
var (
	spoolCaller    = os.Geteuid
	spoolHostOwner = func(uid uint32) bool { return uid == 0 || outsideNamespace(uid) }
)

// statOf is what info says of its file, and a variable so that tests can say who
// owns what is on the way to a spool.
var statOf = func(info fs.FileInfo) (syscall.Stat_t, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return syscall.Stat_t{}, false
	}
	return *st, true
}

// outsideNamespace reports that uid is how this user namespace shows an owner it
// has no uid for, which is then none of the accounts it could record. In the
// host's own namespace every uid is mapped.
func outsideNamespace(uid uint32) bool {
	overflow, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil || strings.TrimSpace(string(overflow)) != strconv.FormatUint(uint64(uid), 10) {
		return false
	}
	mapped, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(mapped)) {
		var inside, outside, count uint64
		if _, err := fmt.Sscan(line, &inside, &outside, &count); err != nil {
			return false
		}
		if uint64(uid) >= inside && uint64(uid)-inside < count {
			return false
		}
	}
	return true
}

// trustedOwner reports whether what uid owns may lead to a spool.
func trustedOwner(uid uint32) bool { return spoolHostOwner(uid) || int(uid) == spoolCaller() }

// CheckSpoolTrust reports why recording and delivery would not use the spool at
// dir. One that does not exist yet has nothing to be said against it.
func CheckSpoolTrust(dir string) error {
	if err := checkSpool(dir); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// checkSpool refuses a directory in which another account than root or the
// caller could swap one journal for another, and one that such an account could
// swap for another directory. Recording asks before it makes a journal, and
// delivery before it reads one.
func checkSpool(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("spool %s: %w", dir, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return untrustedSpool{fmt.Errorf("spool %s is not a directory", dir)}
	case !ok:
		return untrustedSpool{fmt.Errorf("cannot determine the owner of spool %s", dir)}
	case st.Uid != 0 && int(st.Uid) != spoolCaller():
		return untrustedSpool{fmt.Errorf("spool %s is owned by uid %d, which could replace the journals in it", dir, st.Uid)}
	case info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0:
		return untrustedSpool{fmt.Errorf("spool %s is writable by others and has no sticky bit (mode %v)", dir, info.Mode())}
	}
	return checkWayTo(dir)
}

// maxSpoolLinks is the number of symbolic links followed on the way to a spool.
const maxSpoolLinks = 40

// checkWayTo looks at every directory and symbolic link between the root and
// dir: whoever can rename or replace one of them chooses what the spool's name
// leads to.
func checkWayTo(dir string) error {
	const sep = string(filepath.Separator)
	// Not filepath.Abs, which would take "link/.." for the directory the link
	// is in.
	abs := dir
	if !filepath.IsAbs(abs) {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("spool %s: %w", dir, err)
		}
		abs = wd + sep + abs
	}
	at, pending, links := sep, strings.Split(abs, sep), 0
	if err := checkAbove(dir, at); err != nil {
		return err
	}
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		path := filepath.Join(at, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("spool %s: %w", dir, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			st, ok := statOf(info)
			if !ok || !trustedOwner(st.Uid) {
				return untrustedSpool{fmt.Errorf("spool %s is reached through %s, a link that another account owns and can replace", dir, path)}
			}
			if links++; links > maxSpoolLinks {
				return untrustedSpool{fmt.Errorf("spool %s is reached through too many links", dir)}
			}
			target, err := os.Readlink(path)
			if err != nil {
				return fmt.Errorf("spool %s: %w", dir, err)
			}
			if filepath.IsAbs(target) {
				at = sep
			}
			pending = append(strings.Split(target, sep), pending...)
			continue
		}
		// The last one is the spool itself, which checkSpool has judged.
		if len(pending) > 0 {
			if err := checkAbove(dir, path); err != nil {
				return err
			}
		}
		at = path
	}
	return nil
}

// checkAbove judges one directory on the way to the spool at dir. In a sticky
// directory only the owner of an entry can rename it, and the owner of each is
// looked at in turn. Group root may write: it has root's trust.
func checkAbove(dir, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("spool %s: %w", dir, err)
	}
	st, ok := statOf(info)
	if !ok {
		return untrustedSpool{fmt.Errorf("spool %s: cannot determine the owner of %s above it", dir, path)}
	}
	perm := info.Mode().Perm()
	switch {
	case !trustedOwner(st.Uid):
		return untrustedSpool{fmt.Errorf("spool %s: %s above it is owned by uid %d, which could put another directory in its place", dir, path, st.Uid)}
	case (perm&0o002 != 0 || (perm&0o020 != 0 && !spoolHostOwner(st.Gid))) && info.Mode()&fs.ModeSticky == 0:
		return untrustedSpool{fmt.Errorf("spool %s: %s above it is writable by others and has no sticky bit (mode %v)", dir, path, info.Mode())}
	}
	return nil
}
