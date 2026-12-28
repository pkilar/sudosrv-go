// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/exectrace_setuid.go
package logshell

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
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
// With command_log_setid: deny none of this is done: nothing is let go, and the
// program runs without its privilege.
//
// Deciding later is not possible. The stops that show what an exec actually runs
// come after the kernel has withheld the privilege, so the tracer has to decide
// from the path, before. It resolves it as the process will (see resolveAs),
// lets go only for a program root installed, and then checks what became of the
// process (see exectrace_release.go). A session that swaps the path in between
// still has the kernel run something else.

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
func execPath(pid int, abi execABI, e syscallEntry) (path string, argv uintptr, changeable, ok bool) {
	dirfd, pathArg := unix.AT_FDCWD, uint64(0)
	switch e.nr {
	case abi.execve:
		pathArg, argv = e.args[0], uintptr(e.args[1])
	case abi.execveat:
		dirfd, pathArg, argv = int(int32(e.args[0])), e.args[1], uintptr(e.args[2]) // #nosec G115 -- the kernel takes an int
	default:
		return "", 0, false, false
	}
	name, length, err := peekString(pid, uintptr(pathArg))
	if err != nil || length > len(name) {
		return "", 0, false, false
	}
	proc := "/proc/" + strconv.Itoa(pid)
	switch {
	case filepath.IsAbs(name):
		path, changeable, ok = resolveAs(pid, proc+"/root", name)
	case dirfd == unix.AT_FDCWD:
		path, changeable, ok = resolveAs(pid, proc+"/cwd", name)
	case name == "":
		path, ok = proc+"/fd/"+strconv.Itoa(dirfd), true
	default:
		path, changeable, ok = resolveAs(pid, proc+"/fd/"+strconv.Itoa(dirfd), name)
	}
	return path, argv, changeable, ok
}

// maxExecLinks is the number of symbolic links the kernel follows in one path.
const maxExecLinks = 40

// resolveAs walks name from dir as thread tid does, and returns a path by which
// this process reaches the same file. Handing the whole path to the kernel would
// not do: a symbolic link to an absolute path would start at this process's
// root, and /proc/self and /proc/thread-self, however they are reached, would
// name this process and not the one that execs. changeable is true where someone
// other than root can change what the path leads to. ok is false where it cannot
// be followed to the end.
func resolveAs(tid int, dir, name string) (path string, changeable, ok bool) {
	root := "/proc/" + strconv.Itoa(tid) + "/root"
	at, rest, links := dir, strings.Split(name, "/"), 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			// Left to the kernel: at is past every link but its own magic ones.
			at += "/.."
			continue
		}
		var holds unix.Stat_t
		if unix.Stat(at, &holds) != nil {
			return "", false, false
		}
		changeable = changeable || holds.Uid != 0 || holds.Mode&0o022 != 0
		next := at + "/" + part
		info, err := os.Lstat(next)
		if err != nil {
			return "", false, false
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		if onProc, procRoot := procDir(at); onProc {
			if procRoot && (part == "self" || part == "thread-self") {
				self := selfNames(tid, at)
				if part == "thread-self" {
					rest = append([]string{self.process, "task", self.thread}, rest...)
				} else {
					rest = append([]string{self.process}, rest...)
				}
				continue
			}
			if !procRoot {
				// cwd, root, exe, fd/N: only the kernel can follow these, and
				// they lead to the same file whoever asks.
				at = next
				continue
			}
		}
		if links++; links > maxExecLinks {
			return "", false, false
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", false, false
		}
		if filepath.IsAbs(target) {
			at = root
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return at, changeable, true
}

// procDir reports whether dir is in a proc filesystem, and whether it is the
// root of one.
func procDir(dir string) (onProc, procRoot bool) {
	var sfs unix.Statfs_t
	if unix.Statfs(dir, &sfs) != nil || sfs.Type != unix.PROC_SUPER_MAGIC {
		return false, false
	}
	var st unix.Stat_t
	// PROC_ROOT_INO.
	return true, unix.Stat(dir, &st) == nil && st.Ino == 1
}

type taskNames struct{ process, thread string }

// selfNames is what "self" means to thread tid in the proc filesystem at dir: in
// one that is not this process's own, the ids of the thread's pid namespace.
func selfNames(tid int, dir string) taskNames {
	names := taskNames{strconv.Itoa(processID(tid)), strconv.Itoa(tid)}
	var here, there unix.Stat_t
	if unix.Stat("/proc", &here) == nil && unix.Stat(dir, &there) == nil && here.Dev != there.Dev {
		if ids := strings.Fields(procStatus(tid, "NStgid")); len(ids) > 0 {
			names.process = ids[len(ids)-1]
		}
		if ids := strings.Fields(procStatus(tid, "NSpid")); len(ids) > 0 {
			names.thread = ids[len(ids)-1]
		}
	}
	return names
}

// privilegeOf names the privilege for which a process that is about to execute
// path is let go, or returns "". The program it names runs unfollowed, so it
// answers only for one root installed: a file owned by uid 0 with a set-user-ID
// or set-group-ID bit, or with file capabilities. A user can set those bits on a
// file of their own, with a subordinate group for one (/etc/subgid).
func privilegeOf(path string) string {
	privilege, owner := grantedBy(path)
	if owner != 0 {
		return ""
	}
	return privilege
}

// grantedBy names the privilege that executing path would give a process of this
// user that is not traced, and the uid that owns the file.
func grantedBy(path string) (privilege string, owner uint32) {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", 0
	}
	var sfs unix.Statfs_t
	if unix.Statfs(path, &sfs) == nil && sfs.Flags&unix.ST_NOSUID != 0 {
		return "", 0
	}
	// An execve that is going to fail must not end the tracing of its caller.
	if unix.Faccessat(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS) != nil {
		return "", 0
	}
	if isScript(path) {
		return "", 0 // the kernel ignores these bits on a script
	}
	if privilege := setIDPrivilege(st.Mode, int(st.Uid), int(st.Gid)); privilege != "" {
		return privilege, st.Uid
	}
	if hasFileCapabilities(path) {
		return "file capabilities", st.Uid
	}
	return "", 0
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
