// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/recorderproof.go
package logshell

// How a logsh learns that it is running inside a recorded session.
//
// A recording logsh listens on an abstract unix socket named after its process
// id and tells a caller running as the same user which files it is recording.
// The caller believes the answer only if the process that sent it, by the
// kernel's account (SCM_CREDENTIALS), is the ancestor it asked about, and that
// ancestor is this very binary. A variable, a process name, a program that
// squats the socket name and a logsh that records nothing all fail that test.
//
// The limit is the one logsh has throughout: it runs as the recorded user, who
// can interfere with a recorder of their own, for instance by running one under
// a debugger. That is also why a recorder of another user is never believed.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// procRoot and sudoPaths are variables only so that tests can take /proc away
// and stand another binary in for sudo.
var (
	procRoot = "/proc"

	sudoPaths = []string{
		"/usr/bin/sudo",
		"/bin/sudo",
		"/usr/local/bin/sudo",
		// sudo-rs, and the original sudo where sudo-rs has taken its name.
		"/usr/bin/sudo-rs",
		"/usr/lib/cargo/bin/sudo",
		"/usr/bin/sudo.ws",
	}
)

const (
	beaconTimeout  = 2 * time.Second
	maxBeaconReply = 4096
)

func recorderSocketName(pid int) string {
	return "@sudosrv/logsh/recorder/" + strconv.Itoa(pid)
}

// fileID names an open file the same way in every process that holds it.
type fileID struct {
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
	Rdev uint64 `json:"rdev"`
}

func identifyFile(f *os.File) (fileID, bool) {
	if f == nil {
		return fileID{}, false
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return fileID{}, false
	}
	var st unix.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &st) }); err != nil || statErr != nil {
		return fileID{}, false
	}
	// The conversions are needed on some architectures.
	return fileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino), Rdev: uint64(st.Rdev)}, true //nolint:unconvert
}

// recorderReply is what a recorder says about its session.
type recorderReply struct {
	Session string   `json:"session"`
	Input   []fileID `json:"input"`
	Output  []fileID `json:"output"`
}

// covers reports whether everything a process reads and prints through its
// three standard streams is part of the recorder's session.
func (r recorderReply) covers(stdin, stdout, stderr *os.File) bool {
	held := func(f *os.File, recorded []fileID) bool {
		id, ok := identifyFile(f)
		return ok && slices.Contains(recorded, id)
	}
	return held(stdin, r.Input) && held(stdout, r.Output) && held(stderr, r.Output)
}

// recorderBeacon is the recorder's side. A nil beacon does nothing.
type recorderBeacon struct {
	listener *net.UnixListener
	wg       sync.WaitGroup

	mu    sync.Mutex
	reply recorderReply
}

// startRecorderBeacon starts answering for this process's session. It returns
// nil, after saying so, if it cannot: a logsh started inside the session then
// records itself a second time, which loses nothing.
func startRecorderBeacon(session string) *recorderBeacon {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: recorderSocketName(os.Getpid()), Net: "unix"})
	if err != nil {
		Alertf(syslogWarning, "nested sessions will be recorded twice, cannot announce this recorder: %v", err)
		return nil
	}
	b := &recorderBeacon{listener: l, reply: recorderReply{Session: session}}
	b.wg.Go(b.serve)
	return b
}

// cover sets the files the session records.
func (b *recorderBeacon) cover(input, output []*os.File) {
	if b == nil {
		return
	}
	identify := func(files []*os.File) []fileID {
		var ids []fileID
		for _, f := range files {
			if id, ok := identifyFile(f); ok {
				ids = append(ids, id)
			}
		}
		return ids
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reply.Input, b.reply.Output = identify(input), identify(output)
}

// close withdraws the announcement. It is safe to call more than once.
func (b *recorderBeacon) close() {
	if b == nil {
		return
	}
	_ = b.listener.Close()
	b.wg.Wait()
}

func (b *recorderBeacon) serve() {
	for {
		c, err := b.listener.AcceptUnix()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				Alertf(syslogWarning, "nested sessions will be recorded twice, this recorder stopped answering: %v", err)
			}
			return
		}
		b.answer(c)
	}
}

func (b *recorderBeacon) answer(c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	// Abstract sockets have no permissions, so the check is made here.
	if !peerIsSameUser(c) {
		return
	}
	if err := c.SetWriteDeadline(time.Now().Add(beaconTimeout)); err != nil {
		return
	}
	b.mu.Lock()
	reply := b.reply
	b.mu.Unlock()
	// A failed reply leaves the caller recording, which is the safe side.
	_ = json.NewEncoder(c).Encode(reply)
}

func peerIsSameUser(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		return false
	}
	return int(cred.Uid) == os.Getuid()
}

// executableOf describes the binary a process is running. It fails for a
// process this one may not inspect.
func executableOf(pid string) (os.FileInfo, bool) {
	st, err := os.Stat(filepath.Join(procRoot, pid, "exe"))
	return st, err == nil
}

func isSudoProcess(pid int) bool {
	exe, ok := executableOf(strconv.Itoa(pid))
	if !ok {
		return false
	}
	return slices.ContainsFunc(sudoPaths, func(path string) bool {
		st, err := os.Stat(path)
		return err == nil && os.SameFile(exe, st)
	})
}

// sudoRealUIDs returns the real user ids of the sudo process pid and of the
// sudo processes directly above it, which with use_pty is more than one.
func sudoRealUIDs(pid int) []int {
	var uids []int
	for range maxAncestryDepth {
		if pid <= 1 || !isSudoProcess(pid) {
			break
		}
		if uid, ok := realUID(pid); ok {
			uids = append(uids, uid)
		}
		_, ppid, ok := procInfo(pid)
		if !ok {
			break
		}
		pid = ppid
	}
	return uids
}

func realUID(pid int) (int, bool) {
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(raw)) {
		if rest, found := strings.CutPrefix(line, "Uid:"); found {
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				break
			}
			uid, err := strconv.Atoi(fields[0])
			return uid, err == nil
		}
	}
	return 0, false
}

// enclosingRecorder asks the ancestor pid whether it records this process, and
// returns its session id if it does.
func enclosingRecorder(pid int) (string, bool) {
	exe, ok := executableOf(strconv.Itoa(pid))
	if !ok {
		return "", false
	}
	self, ok := executableOf("self")
	if !ok || !os.SameFile(exe, self) {
		return "", false
	}
	reply, err := askRecorder(pid)
	if err != nil || !reply.covers(os.Stdin, os.Stdout, os.Stderr) {
		return "", false
	}
	return reply.Session, true
}

var errNotTheRecorder = errors.New("answered by another process")

// askRecorder returns the reply sent by the process pid itself. The socket name
// proves nothing, anyone may bind it, so every part of the reply must carry the
// kernel's word that pid sent it.
func askRecorder(pid int) (recorderReply, error) {
	var reply recorderReply
	dialer := net.Dialer{
		Timeout: beaconTimeout,
		// Set before connecting, so that no reply can precede it.
		Control: func(_, _ string, raw syscall.RawConn) error {
			var optErr error
			err := raw.Control(func(fd uintptr) {
				optErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
			})
			return errors.Join(err, optErr)
		},
	}
	conn, err := dialer.DialContext(context.Background(), "unix", recorderSocketName(pid))
	if err != nil {
		return reply, err
	}
	defer func() { _ = conn.Close() }()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return reply, errNotTheRecorder
	}
	if err := conn.SetReadDeadline(time.Now().Add(beaconTimeout)); err != nil {
		return reply, err
	}
	var body []byte
	buf := make([]byte, maxBeaconReply)
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	for len(body) < maxBeaconReply {
		n, oobn, _, _, err := unixConn.ReadMsgUnix(buf, oob)
		if n > 0 {
			if !sentBy(oob[:oobn], pid) {
				return reply, errNotTheRecorder
			}
			body = append(body, buf[:n]...)
		}
		if err != nil || n == 0 {
			break
		}
	}
	// A short or damaged reply does not decode.
	return reply, json.Unmarshal(body, &reply)
}

func sentBy(oob []byte, pid int) bool {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for i := range messages {
		if cred, err := unix.ParseUnixCredentials(&messages[i]); err == nil {
			return int(cred.Pid) == pid && int(cred.Uid) == os.Getuid()
		}
	}
	return false
}
