// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_setuid.go
package logshell

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SETUID PROGRAMS. The kernel does not grant a setuid, setgid or file-capability
// program its privilege when the process executing it is traced by an
// unprivileged tracer, so under exec tracing alone sudo and su stop working.
// The tracer therefore has to let go BEFORE such an execve, which means stopping
// at system calls, the only stop that comes early enough.
//
// Stopping at every system call of every process makes syscall-heavy programs
// many times slower, so only processes that are likely to execute another
// program in place are stopped that way: the session's shell, every newly forked
// process until it executes something, and shells and wrappers such as env and
// nohup afterwards. Any other program that replaces itself with a setuid one is
// not caught, and that one runs without its privilege.
//
// Letting go before the exec means the kernel resolves the path afterwards, so a
// session that swaps the path in between runs something else untraced. There is
// no attached tracer left to see it.

// launchers are the programs, by the base name of their executable, that stay
// stopped at system calls because executing another program in place is their
// job.
var launchers = []string{
	"sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "fish", "csh", "tcsh",
	"busybox", "coreutils", "env", "nice", "nohup", "setsid", "stdbuf", "ionice", "timeout",
	"time", "chrt", "taskset", "flock",
}

func isLauncher(exe string) bool {
	return slices.Contains(launchers, filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
}

// maxTracedArgs and maxTracedString bound what of an exec is recorded from a
// stopped process's memory. maxCountedArgs and maxMeasuredString bound how far
// past them it is measured: the kernel refuses an argument of 128 KiB, so an
// exec that reaches either bound fails.
const (
	maxTracedArgs     = 1024
	maxTracedString   = 32 << 10
	maxCountedArgs    = 1 << 20
	maxMeasuredString = 128 << 10
)

// syscallEntry is the part of struct ptrace_syscall_info the tracer reads.
type syscallEntry struct {
	op   uint8
	_    [3]uint8
	arch uint32
	ip   uint64
	sp   uint64
	nr   uint64
	args [6]uint64
}

const (
	ptraceGetSyscallInfo = 0x420e // Linux 5.3
	syscallInfoEntry     = 1
)

func getSyscallEntry(pid int) (syscallEntry, error) {
	var info syscallEntry
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceGetSyscallInfo, uintptr(pid),
		unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0) // #nosec G103 -- the kernel writes at most the size passed
	if errno != 0 {
		return info, errno
	}
	return info, nil
}

// peekString reads a NUL-terminated string from a stopped tracee. It returns at
// most maxTracedString bytes of it, and its whole length.
func peekString(pid int, addr uintptr) (string, int, error) {
	var out []byte
	var chunk [64]byte
	for length := 0; ; {
		n, err := syscall.PtracePeekData(pid, addr+uintptr(length), chunk[:])
		end := bytes.IndexByte(chunk[:n], 0)
		got := chunk[:n]
		if end >= 0 {
			got = chunk[:end]
		}
		out = append(out, got[:min(len(got), maxTracedString-len(out))]...)
		length += len(got)
		if end >= 0 || length >= maxMeasuredString {
			return string(out), length, nil
		}
		if err != nil {
			return string(out), length, err
		}
	}
}

// peekArgv reads a NULL-terminated argument vector of pointers of word bytes
// from a stopped tracee. What it does not return whole it marks, both in the
// vector and in cut, which is empty for a vector returned as it is.
func peekArgv(pid int, addr uintptr, word int) (argv []string, cut string) {
	var buf [8]byte
	var count, short, longest int
	unread := false
	for ; count < maxCountedArgs; count++ {
		if _, err := syscall.PtracePeekData(pid, addr+uintptr(count*word), buf[:word]); err != nil {
			unread = true
			break
		}
		ptr := uint64(binary.NativeEndian.Uint32(buf[:4]))
		if word == 8 {
			ptr = binary.NativeEndian.Uint64(buf[:])
		}
		if ptr == 0 {
			break
		}
		if count >= maxTracedArgs {
			continue
		}
		arg, length, err := peekString(pid, uintptr(ptr))
		if err != nil {
			unread = true
			break
		}
		if length > len(arg) {
			short++
			longest = max(longest, length)
			arg += fmt.Sprintf("...[truncated, argument of %d bytes]", length)
		}
		argv = append(argv, arg)
	}
	var notes []string
	if count > maxTracedArgs {
		note := fmt.Sprintf("%d arguments, %d recorded", count, maxTracedArgs)
		notes = append(notes, note)
		argv = append(argv, "...[truncated: "+note+"]")
	}
	if short > 0 {
		notes = append(notes, fmt.Sprintf("%d of the arguments cut at %d bytes, the longest of %d", short, maxTracedString, longest))
	}
	if unread {
		note := fmt.Sprintf("the arguments could not be read past the first %d", len(argv))
		notes = append(notes, note)
		argv = append(argv, "...[truncated: "+note+"]")
	}
	return argv, strings.Join(notes, "; ")
}

// execPath is the file an execve or execveat at its entry stop is about to run,
// as a path this process can examine, and its argument vector's address. ok is
// false for any other system call.
func execPath(pid int, abi execABI, e syscallEntry) (path string, argv uintptr, ok bool) {
	dirfd, pathArg := unix.AT_FDCWD, uint64(0)
	switch e.nr {
	case abi.execve:
		pathArg, argv = e.args[0], uintptr(e.args[1])
	case abi.execveat:
		dirfd, pathArg, argv = int(int32(e.args[0])), e.args[1], uintptr(e.args[2]) // #nosec G115 -- the kernel takes an int
	default:
		return "", 0, false
	}
	name, length, err := peekString(pid, uintptr(pathArg))
	if err != nil || length > len(name) {
		return "", 0, false
	}
	proc := "/proc/" + strconv.Itoa(pid)
	// Concatenated, not joined: ".." must be resolved by the kernel, after the
	// symbolic link in front of it.
	switch {
	case filepath.IsAbs(name):
		path = proc + "/root" + name
	case dirfd == unix.AT_FDCWD:
		path = proc + "/cwd/" + name
	case name == "":
		path = proc + "/fd/" + strconv.Itoa(dirfd)
	default:
		path = proc + "/fd/" + strconv.Itoa(dirfd) + "/" + name
	}
	return path, argv, true
}

// privilegeOf names the privilege that executing path would give a process of
// this user, or returns "" when it would give none. It must not answer for a
// file the user could have made: the program it names is run unfollowed.
func privilegeOf(path string) string {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return ""
	}
	var fs unix.Statfs_t
	if unix.Statfs(path, &fs) == nil && fs.Flags&unix.ST_NOSUID != 0 {
		return ""
	}
	// An execve that is going to fail must not end the tracing of its caller.
	if unix.Faccessat(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS) != nil {
		return ""
	}
	if isScript(path) {
		return "" // the kernel ignores these bits on a script
	}
	if privilege := setIDPrivilege(st.Mode, int(st.Uid), int(st.Gid)); privilege != "" {
		return privilege
	}
	if hasFileCapabilities(path) {
		return "file capabilities"
	}
	return ""
}

// setIDPrivilege is privilegeOf for the mode bits and ownership of a file.
func setIDPrivilege(mode uint32, uid, gid int) string {
	switch {
	case mode&unix.S_ISUID != 0 && uid != os.Geteuid():
		return "setuid"
	case mode&unix.S_ISGID != 0 && mode&unix.S_IXGRP != 0 && !inGroup(gid):
		return "setgid"
	}
	return ""
}

func isScript(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- only the first two bytes are compared
	if err != nil {
		return false // execute-only, which a script cannot usefully be
	}
	defer f.Close() //nolint:errcheck // opened read-only
	var magic [2]byte
	n, _ := f.Read(magic[:])
	return n == 2 && string(magic[:]) == "#!"
}

// inGroup reports whether this process already has gid. A user can make a file
// setgid to any group they are in, and running it gains nothing.
func inGroup(gid int) bool {
	if gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	return err == nil && slices.Contains(groups, gid)
}

// hasFileCapabilities reports capabilities that apply outside a user namespace.
// A revision 3 attribute with a non-zero root uid is one a user can write on
// their own file from a namespace of their own.
func hasFileCapabilities(path string) bool {
	var data [24]byte
	n, err := unix.Getxattr(path, "security.capability", data[:])
	if err != nil {
		return errors.Is(err, unix.ERANGE)
	}
	const revisionMask, revision3 = 0xff000000, 0x03000000
	if n >= 24 && binary.LittleEndian.Uint32(data[:4])&revisionMask == revision3 {
		return binary.LittleEndian.Uint32(data[20:24]) == 0
	}
	return n > 0
}
