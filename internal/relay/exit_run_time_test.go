// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"time"

	"sudosrv/internal/protocol"

	"google.golang.org/protobuf/proto"
)

func exitWithoutRunTime(value int32) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: value}}}
}

func exitWithRunTime(value int32, run *pb.TimeSpec) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: value, RunTime: run}}}
}

// rawFrames reads n length-prefixed frames as they are on the wire.
func rawFrames(conn net.Conn, n int) ([]byte, error) {
	var all []byte
	for range n {
		prefix := make([]byte, 4)
		if _, err := io.ReadFull(conn, prefix); err != nil {
			return all, err
		}
		payload := make([]byte, binary.BigEndian.Uint32(prefix))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return all, err
		}
		all = append(append(all, prefix...), payload...)
	}
	return all, nil
}

// An ExitMessage with no run_time goes upstream with a zero one, and nothing
// else is changed, on the wire or in the journal.
func TestExitWithoutRunTimeIsForwardedWithAZeroOne(t *testing.T) {
	cases := map[string]struct{ journalled, forwarded *pb.ClientMessage }{
		"no run_time": {exitWithoutRunTime(3), exitWithRunTime(3, &pb.TimeSpec{})},
		"a run_time":  {exitWithRunTime(3, &pb.TimeSpec{TvSec: 7, TvNsec: 9}), exitWithRunTime(3, &pb.TimeSpec{TvSec: 7, TvNsec: 9})},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			j := newParkedJournal(t, eventOnlyAccept(), tc.journalled)
			journal := readBytes(t, j.path)

			sent := make(chan []byte, 2)
			capture := func(proc protocol.Processor, conn net.Conn) {
				got, err := rawFrames(conn, 2)
				if err != nil {
					t.Errorf("read what the relay sent: %v", err)
				}
				sent <- got
				drain(proc)
			}
			// The first upstream resets, so the journal can be looked at.
			addr := startExchangeUpstream(t, nil, func(proc protocol.Processor, conn net.Conn) {
				capture(proc, conn)
				_ = tcpUnder(t, conn).SetLinger(0)
			}, capture)
			cfg := durabilityConfig(addr)

			if err := flushParked(t, j, cfg); err == nil {
				t.Fatal("flush succeeded against an upstream that reset")
			}
			requireKeptForRetry(t, j, journal)
			if err := flushParked(t, j, cfg); err != nil {
				t.Fatalf("flush: %v", err)
			}

			accept, err := proto.Marshal(eventOnlyAccept())
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			exit, err := proto.Marshal(tc.forwarded)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			want := append(framed(accept...), framed(exit...)...)
			for range 2 {
				if got := <-sent; !bytes.Equal(got, want) {
					t.Errorf("sent % x, want % x", got, want)
				}
			}
		})
	}
}

// startReleasedC runs the installed sudo_logsrvd on a loopback port.
func startReleasedC(t *testing.T) string {
	t.Helper()
	return startReleasedCWith(t, "", "")
}

// startReleasedCWith is startReleasedC with listen appended to the listen
// address, "(tls)" for a TLS listener, and server added to the [server] section.
func startReleasedCWith(t *testing.T, listen, server string) string {
	t.Helper()
	const binary = "/usr/bin/sudo_logsrvd"
	if _, err := os.Stat(binary); err != nil {
		t.Skipf("%s is not installed: %v", binary, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	group, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Fatalf("LookupGroupId: %v", err)
	}
	dir := t.TempDir()
	conf := fmt.Sprintf("[server]\nlisten_address = %s"+listen+"\n"+server+"pid_file = %s/pid\nserver_log = stderr\n"+
		"[iolog]\niolog_dir = %s/io\niolog_user = %s\niolog_group = %s\n"+
		"[eventlog]\nlog_type = logfile\nlog_format = json\n[logfile]\npath = %s/events\n",
		addr, dir, dir, me.Username, group.Name, dir)
	path := filepath.Join(dir, "logsrvd.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cmd := exec.Command(binary, "-n", "-f", path)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", binary, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			return addr
		}
		time.Sleep(10 * time.Millisecond) // the server is starting
	}
	t.Fatalf("%s did not start listening", binary)
	return ""
}

func TestReleasedSudoLogsrvdTakesAnExitWithoutRunTime(t *testing.T) {
	addr := startReleasedC(t)
	sessions := map[string]*pb.ClientMessage{"event-only": eventOnlyAccept(), "I/O": ioAccept()}
	for name, accept := range sessions {
		t.Run(name, func(t *testing.T) {
			// sudo always names the arguments, and 1.9.17p2 crashes on an I/O
			// session that does not.
			accept.GetAcceptMsg().InfoMsgs = append(accept.GetAcceptMsg().InfoMsgs, &pb.InfoMessage{Key: "runargv",
				Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"/bin/ls"}}}})
			msgs := []*pb.ClientMessage{accept}
			if accept.GetAcceptMsg().GetExpectIobufs() {
				msgs = append(msgs, secTtyout("x"))
			}
			j := newParkedJournal(t, append(msgs, exitWithoutRunTime(0))...)

			if err := flushParked(t, j, durabilityConfig(addr)); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix)
		})
	}
}
