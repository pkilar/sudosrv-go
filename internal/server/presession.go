// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/presession.go
package server

import (
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"time"
)

// A peer has server_timeout from being accepted to delivering its first Accept,
// Reject or Restart message, or nothing more is read from it. That covers the
// TLS handshake and the hello exchange, so a silent or stalled peer cannot hold
// one of max_connections slots for good.
//
// Once that message has arrived the bound is gone for the life of the
// connection. A sudo session can be silent for hours, and dropping it makes sudo
// kill the command it is logging, so established sessions have no read timeout
// unless idle_timeout asks for one.
//
// The message and the timer race, and the message wins if it gets through: one
// that was read in full while the timer was firing is admitted by the handler,
// so the connection it arrived on must stay. The bound is then lifted again
// rather than left to drop that session at its next read.
// Conformance: docs/logsrvd-reference/ ARCH-024.

// preSessionListener puts a preSessionConn around every accepted connection. It
// sits beneath TLS, so that the handler is still given a *tls.Conn.
type preSessionListener struct{ net.Listener }

func (l preSessionListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err // unwrapped: the accept loop looks for net.ErrClosed
	}
	return &preSessionConn{Conn: conn}, nil
}

// preSessionConn enforces the bound on one connection. It learns that the peer
// has met it from the protocol processor reading the connection, which calls
// ObserveClientMessage. It also remembers that the peer's stream has ended,
// which the handler above TLS cannot tell from a close_notify.
//
// On expiry it sets a read deadline in the past and refuses to move it. That
// fails the read in progress and all later ones, including when the handler
// sets an idle_timeout deadline of its own, and leaves the write side usable so
// that the handler can still write to the connection before it closes it.
type preSessionConn struct {
	net.Conn

	ended atomic.Bool // the peer has ended its TCP stream

	mu      sync.Mutex
	timer   *time.Timer // nil unless armed
	settled bool        // the peer met the bound, or no longer has to
	expired bool        // reads are cut off: the bound ran out, unmet
	// readDeadline is the one last asked for through this connection, which
	// is what comes back into force if the bound is lifted after expiring.
	readDeadline time.Time
}

// Read notes the end of the peer's stream.
func (c *preSessionConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.ended.Store(true)
	}
	return n, err
}

// StreamEnded reports whether the peer has ended its TCP stream.
func (c *preSessionConn) StreamEnded() bool { return c.ended.Load() }

// preSessionConnOf finds the preSessionConn of an accepted connection, or nil.
func preSessionConnOf(conn net.Conn) *preSessionConn {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	c, _ := conn.(*preSessionConn)
	return c
}

// arm starts the bound. A timeout of zero or less means there is none, as for
// every use of server_timeout.
func (c *preSessionConn) arm(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timer = time.AfterFunc(timeout, func() { c.expire(timeout) })
}

// disarm releases the timer. It is called when the connection is finished with.
func (c *preSessionConn) disarm() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settleLocked()
}

// meet records that the peer's first session message got through, lifting the
// cut-off if the timer fired while it was being decoded.
func (c *preSessionConn) meet() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settleLocked()
	if !c.expired {
		return
	}
	c.expired = false
	slog.Info("First message had already arrived when server_timeout ran out; keeping the connection",
		"remote_addr", c.RemoteAddr())
	if err := c.Conn.SetReadDeadline(c.readDeadline); err != nil {
		slog.Warn("Failed to restore the read deadline", "error", err, "remote_addr", c.RemoteAddr())
	}
}

// settleLocked makes a timer that has not yet acted do nothing.
func (c *preSessionConn) settleLocked() {
	c.settled = true
	if c.timer != nil {
		c.timer.Stop()
	}
}

// ObserveClientMessage implements protocol.ClientMessageObserver.
func (c *preSessionConn) ObserveClientMessage(msg *pb.ClientMessage) {
	switch msg.Type.(type) {
	case *pb.ClientMessage_AcceptMsg, *pb.ClientMessage_RejectMsg, *pb.ClientMessage_RestartMsg:
		c.meet()
	}
}

func (c *preSessionConn) expire(timeout time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.settled {
		return
	}
	c.expired = true
	slog.Warn("No Accept, Reject or Restart message within server_timeout; closing connection",
		"remote_addr", c.RemoteAddr(), "server_timeout", timeout)
	if err := c.Conn.SetReadDeadline(time.Unix(1, 0)); err != nil {
		// Without a deadline there is only closing left.
		slog.Debug("Failed to expire read deadline", "error", err, "remote_addr", c.RemoteAddr())
		if err := c.Close(); err != nil {
			slog.Debug("Failed to close timed out connection", "error", err, "remote_addr", c.RemoteAddr())
		}
	}
}

// SetReadDeadline does not move the deadline once the bound has run out.
func (c *preSessionConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	if c.expired {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}

// SetDeadline moves only the write deadline once the bound has run out.
func (c *preSessionConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	if c.expired {
		return c.SetWriteDeadline(t)
	}
	return c.Conn.SetDeadline(t)
}
