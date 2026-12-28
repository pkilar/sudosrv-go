// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net"
	"sudosrv/internal/eventlog"
	"sync"
)

// maxConnections caps the connections the API serves at once. It is an
// administrative endpoint with few clients, and without a cap any peer that can
// reach it can use up the file descriptors the log server needs.
const maxConnections = 64

// limitListener closes a connection that would exceed the cap, rather than
// leaving it queued, so that the peer learns at once.
type limitListener struct {
	net.Listener
	slots    chan struct{}
	refusals eventlog.LogLimiter
}

func newLimitListener(l net.Listener) *limitListener {
	return &limitListener{Listener: l, slots: make(chan struct{}, maxConnections)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err // unwrapped: net/http tests for net.ErrClosed
		}
		select {
		case l.slots <- struct{}{}:
			return &limitConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
		}
		if suppressed, ok := l.refusals.Allow(); ok {
			slog.Warn("Management API connection limit reached, refusing connection",
				"remote_addr", conn.RemoteAddr().String(), "limit", maxConnections, "suppressed", suppressed)
		}
		if err := conn.Close(); err != nil {
			slog.Debug("Failed to close a refused API connection", "error", err)
		}
	}
}

// limitConn gives its slot back when it is closed.
type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
