// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net"
	"slices"
	"sudosrv/internal/eventlog"
	"sync"
)

// The API is an administrative endpoint with few clients, and without a cap any
// peer that can reach it can use up the file descriptors the log server needs.
const (
	// maxConnections caps the connections served at once.
	maxConnections = 64
	// maxUnauthenticated caps those among them that have not yet presented the
	// token. The oldest of these makes way for a new connection, so that peers
	// without the token, however many and however patient, cannot keep one with
	// the token out; and they never cost an authenticated connection its place.
	maxUnauthenticated = 32
)

// limitListener enforces both caps as connections are accepted.
type limitListener struct {
	net.Listener

	mu   sync.Mutex
	open int
	// unauthenticated holds the open connections that have not presented the
	// token, oldest first.
	unauthenticated []*limitConn

	refusals  eventlog.LogLimiter
	evictions eventlog.LogLimiter
}

func newLimitListener(l net.Listener) *limitListener {
	return &limitListener{Listener: l}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err // unwrapped: net/http tests for net.ErrClosed
		}
		admitted, evicted := l.admit(conn)
		if evicted != nil {
			if suppressed, ok := l.evictions.Allow(); ok {
				slog.Warn("Management API: too many connections without the token, closing the oldest",
					"remote_addr", evicted.RemoteAddr().String(), "limit", maxUnauthenticated, "suppressed", suppressed)
			}
			if err := evicted.Conn.Close(); err != nil {
				slog.Debug("Failed to close an evicted API connection", "error", err)
			}
		}
		if admitted != nil {
			return admitted, nil
		}
		// Every place is held by a peer that has the token.
		if suppressed, ok := l.refusals.Allow(); ok {
			slog.Warn("Management API connection limit reached, refusing connection",
				"remote_addr", conn.RemoteAddr().String(), "limit", maxConnections, "suppressed", suppressed)
		}
		if err := conn.Close(); err != nil {
			slog.Debug("Failed to close a refused API connection", "error", err)
		}
	}
}

// admit gives conn a place, taking it from the oldest unauthenticated connection
// when either cap is reached. That one is returned for the caller to close.
// admitted is nil if there is no place to give.
func (l *limitListener) admit(conn net.Conn) (admitted, evicted *limitConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= maxConnections || len(l.unauthenticated) >= maxUnauthenticated {
		if len(l.unauthenticated) == 0 {
			return nil, nil
		}
		evicted = l.unauthenticated[0]
		l.forget(evicted)
	}
	admitted = &limitConn{Conn: conn, listener: l}
	l.unauthenticated = append(l.unauthenticated, admitted)
	l.open++
	return admitted, evicted
}

// forget gives c's place back, once. The caller holds mu.
func (l *limitListener) forget(c *limitConn) {
	if c.gone {
		return
	}
	c.gone = true
	l.open--
	l.noLongerWaiting(c)
}

// noLongerWaiting takes c out of those that may be closed for a newcomer. The
// caller holds mu.
func (l *limitListener) noLongerWaiting(c *limitConn) {
	if i := slices.Index(l.unauthenticated, c); i >= 0 {
		l.unauthenticated = slices.Delete(l.unauthenticated, i, i+1)
	}
}

// limitConn gives its place back when it is closed.
type limitConn struct {
	net.Conn
	listener *limitListener

	gone bool // guarded by listener.mu
}

// authenticated records that the peer has presented the token, after which no
// other connection can take this one's place.
func (c *limitConn) authenticated() {
	c.listener.mu.Lock()
	defer c.listener.mu.Unlock()
	c.listener.noLongerWaiting(c)
}

func (c *limitConn) Close() error {
	defer func() {
		c.listener.mu.Lock()
		defer c.listener.mu.Unlock()
		c.listener.forget(c)
	}()
	return c.Conn.Close()
}
