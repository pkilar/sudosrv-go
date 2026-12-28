// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"io"
	"net"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
)

// endsWithItsHello is an upstream whose ServerHello and FIN arrive in one
// segment, so that its side has ended before the client has sent anything more.
// It never reads what follows.
func endsWithItsHello(t *testing.T, release <-chan struct{}) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		proc := protocol.NewProcessor(conn, conn)
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			t.Errorf("accepted a %T, not a TCP connection", conn)
			return
		}
		raw, err := tcp.SyscallConn()
		if err != nil {
			t.Errorf("SyscallConn: %v", err)
			return
		}
		if err := raw.Control(func(fd uintptr) {
			if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CORK, 1); err != nil {
				t.Errorf("TCP_CORK: %v", err)
			}
		}); err != nil {
			t.Errorf("Control: %v", err)
		}
		if err := proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}); err != nil {
			t.Errorf("write ServerHello: %v", err)
		}
		if err := tcp.CloseWrite(); err != nil {
			t.Errorf("CloseWrite: %v", err)
		}
		<-release
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String()
}

func TestEventOnlyJournalIsKeptWhenTheUpstreamEndedBeforeReceivingIt(t *testing.T) {
	release := make(chan struct{})
	addr := endsWithItsHello(t, release)
	t.Cleanup(func() { close(release) }) // runs before the upstream is waited for
	j, want := eventSession(t)

	err := flushParked(t, j, durabilityConfig(addr))
	if err == nil {
		t.Fatal("flush succeeded though the upstream had ended its side before the records were sent")
	}
	requireKeptForRetry(t, j, want)
}

// An upstream that shuts down says so. That is no refusal: the journal is kept
// for the next attempt, whatever the upstream was being waited for.
func TestJournalIsKeptWhenTheUpstreamIsShuttingDown(t *testing.T) {
	notice := errorReply(logsrvclient.ShutdownReason)
	ioJournal := []*pb.ClientMessage{ioAccept(), secTtyout("x"), exitMsg()}
	cases := map[string]struct {
		msgs   []*pb.ClientMessage
		handle exchange
	}{
		"event-only, after reading everything": {
			msgs:   []*pb.ClientMessage{eventOnlyAccept(), exitMsg()},
			handle: takeThenReply(notice),
		},
		"I/O, instead of a log_id": {msgs: ioJournal, handle: refuseAtOnce(notice)},
		"I/O, instead of the commit point": {
			msgs: ioJournal,
			handle: func(proc protocol.Processor, conn net.Conn) {
				if _, err := proc.ReadClientMessage(); err != nil {
					return
				}
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
				for range 2 {
					if _, err := proc.ReadClientMessage(); err != nil {
						return
					}
				}
				_ = proc.WriteServerMessage(notice)
				_, _ = io.Copy(io.Discard, conn)
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			j := newParkedJournal(t, tc.msgs...)
			want := readBytes(t, j.path)
			addr := startExchangeUpstream(t, nil, tc.handle)

			if err := flushParked(t, j, durabilityConfig(addr)); err == nil {
				t.Fatal("flush succeeded although the upstream was shutting down")
			}
			requireKeptForRetry(t, j, want)
		})
	}
}
