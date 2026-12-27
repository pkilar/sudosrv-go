// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// scriptedConn serves the bytes of in and remembers the read deadline set on
// it. onDrained runs as the last byte is handed out, before the reader can
// decode it.
type scriptedConn struct {
	net.Conn // nil: only the methods below are used

	in        bytes.Buffer
	onDrained func()

	mu       sync.Mutex
	deadline time.Time
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if d := c.readDeadline(); !d.IsZero() && !time.Now().Before(d) {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := c.in.Read(p)
	if c.in.Len() == 0 && c.onDrained != nil {
		c.onDrained()
		c.onDrained = nil
	}
	return n, err
}

func (c *scriptedConn) readDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline
}

func (c *scriptedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptedConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *scriptedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }

// frame is msg as it travels on the wire.
func frame(t *testing.T, msg *pb.ClientMessage) []byte {
	t.Helper()
	var wire bytes.Buffer
	if err := protocol.NewProcessor(&wire, &wire).WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	return wire.Bytes()
}

func sessionMessages() map[string]*pb.ClientMessage {
	return map[string]*pb.ClientMessage{
		"accept":  ioAccept("/bin/true"),
		"reject":  {Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{Reason: "no"}}},
		"restart": {Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{LogId: "id"}}},
	}
}

// The timer may fire between the last byte of the first message being read and
// the message being seen. The handler admits that session, so the connection
// must stay usable, with the deadline its user had asked for.
func TestPreSessionConn_TimerFiringDuringDecodeKeepsTheSession(t *testing.T) {
	setters := map[string]func(*preSessionConn, time.Time) error{
		"no deadline":     nil,
		"SetReadDeadline": (*preSessionConn).SetReadDeadline,
		"SetDeadline":     (*preSessionConn).SetDeadline,
	}
	for messageName, msg := range sessionMessages() {
		for setterName, set := range setters {
			t.Run(messageName+"/"+setterName, func(t *testing.T) {
				under := &scriptedConn{}
				c := &preSessionConn{Conn: under}
				c.arm(time.Hour)
				defer c.disarm()
				var want time.Time
				if set != nil {
					want = time.Now().Add(time.Hour)
					if err := set(c, want); err != nil {
						t.Fatalf("set deadline: %v", err)
					}
				}
				under.in.Write(frame(t, msg))
				under.onDrained = func() { c.expire(time.Hour) }
				proc := protocol.NewProcessor(c, c)

				if _, err := proc.ReadClientMessage(); err != nil {
					t.Fatalf("first message: %v", err)
				}

				if got := under.readDeadline(); !got.Equal(want) {
					t.Errorf("read deadline = %v, want %v", got, want)
				}
				under.in.Write(frame(t, ioAccept("/bin/next")))
				if _, err := proc.ReadClientMessage(); err != nil {
					t.Errorf("message after the first: %v", err)
				}
			})
		}
	}
}

// A timer that fires before the message has been read wins: the read fails and
// no message gets through.
func TestPreSessionConn_TimerBeforeTheMessageIsReadCutsItOff(t *testing.T) {
	under := &scriptedConn{}
	c := &preSessionConn{Conn: under}
	c.arm(time.Hour)
	defer c.disarm()
	under.in.Write(frame(t, ioAccept("/bin/true")))
	c.expire(time.Hour)

	msg, err := protocol.NewProcessor(c, c).ReadClientMessage()

	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read = %v, %v, want a deadline error", msg, err)
	}
}

// Whichever way the two interleave, a connection whose first message got
// through ends up with no cut-off.
func TestPreSessionConn_ConcurrentTimerAndFirstMessage(t *testing.T) {
	accept := ioAccept("/bin/true")
	for range 200 {
		under := &scriptedConn{}
		c := &preSessionConn{Conn: under}
		c.arm(time.Hour)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { <-start; c.expire(time.Hour) })
		wg.Go(func() { <-start; c.ObserveClientMessage(accept) })

		close(start)
		wg.Wait()

		if got := under.readDeadline(); !got.IsZero() {
			t.Fatalf("read deadline = %v after the first message got through, want none", got)
		}
		c.disarm()
	}
}
