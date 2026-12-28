// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"math/rand/v2"
	"net"
	"sudosrv/internal/eventlog"
	"sync"
)

// The API is an administrative endpoint with few clients, and without a cap any
// peer that can reach it can use up the file descriptors the log server needs.
// Connections are counted apart by whether they have presented the token.
const (
	// maxAuthenticated caps the connections that have presented the token. One
	// more is told so and closed; none that holds a place loses it to another.
	maxAuthenticated = 64
	// maxUnauthenticated caps the connections that have not presented it yet,
	// which every client's is until its first request has been read. When all
	// these places are taken, one chosen at random is closed to admit the
	// next. A client's connection therefore outlasts k newer arrivals with
	// probability (1-1/maxUnauthenticated)^k: a peer without the token that
	// connects fast enough can still make a client fail, the more often the
	// faster it connects and the longer the client's request takes to arrive,
	// but no number of arrivals makes that certain.
	//
	// The places cost up to this many file descriptors, of the 65536 the
	// packaged unit allows, and about 20 MiB of memory when all are held by
	// peers that send nothing. At worst, when each has finished a TLS handshake
	// and sent most of the largest request header accepted, about 70 MiB.
	maxUnauthenticated = 1024
)

// limitListener enforces both caps.
type limitListener struct {
	net.Listener

	mu sync.Mutex
	// authenticated counts the open connections that have presented the token.
	authenticated int
	// unauthenticated holds the other open ones, in no particular order.
	unauthenticated []*limitConn
	// choose returns the index, below n, of the connection to close.
	choose func(n int) int

	evictions eventlog.LogLimiter
}

func newLimitListener(l net.Listener) *limitListener {
	return &limitListener{Listener: l, choose: rand.IntN}
}

func (l *limitListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err // unwrapped: net/http tests for net.ErrClosed
	}
	admitted, evicted := l.admit(conn)
	if evicted != nil {
		if suppressed, ok := l.evictions.Allow(); ok {
			slog.Warn("Management API: too many connections without the token, closing one at random",
				"remote_addr", evicted.RemoteAddr().String(), "limit", maxUnauthenticated, "suppressed", suppressed)
		}
		if err := evicted.Conn.Close(); err != nil {
			slog.Debug("Failed to close an evicted API connection", "error", err)
		}
	}
	return admitted, nil
}

// admit gives conn a place among the connections without the token. If they are
// all taken, one of those that held them loses its place and is returned for the
// caller to close.
func (l *limitListener) admit(conn net.Conn) (admitted, evicted *limitConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.unauthenticated); n >= maxUnauthenticated {
		evicted = l.unauthenticated[l.choose(n)]
		l.forget(evicted)
	}
	admitted = &limitConn{Conn: conn, listener: l, slot: len(l.unauthenticated)}
	l.unauthenticated = append(l.unauthenticated, admitted)
	return admitted, evicted
}

// forget gives c's place back, once. The caller holds mu.
func (l *limitListener) forget(c *limitConn) {
	if c.gone {
		return
	}
	c.gone = true
	if c.slot < 0 {
		l.authenticated--
		return
	}
	l.noLongerWaiting(c)
}

// noLongerWaiting takes c out of those that may be closed for a newcomer. The
// caller holds mu.
func (l *limitListener) noLongerWaiting(c *limitConn) {
	last := len(l.unauthenticated) - 1
	moved := l.unauthenticated[last]
	l.unauthenticated[c.slot], moved.slot = moved, c.slot
	l.unauthenticated[last] = nil
	l.unauthenticated = l.unauthenticated[:last]
	c.slot = -1
}

// limitConn gives its place back when it is closed.
type limitConn struct {
	net.Conn
	listener *limitListener

	// Both are guarded by listener.mu. slot is where the connection stands in
	// listener.unauthenticated, or -1 once it has presented the token. gone says
	// that it has given its place back.
	slot int
	gone bool
}

// authenticate records that the peer has presented the token, after which no
// other connection can take this one's place. It reports false if every place
// for such a connection is taken; the request is then not to be served.
func (c *limitConn) authenticate() bool {
	l := c.listener
	l.mu.Lock()
	defer l.mu.Unlock()
	// Nothing to count: it has its place already, or has lost its connection.
	if c.gone || c.slot < 0 {
		return true
	}
	if l.authenticated >= maxAuthenticated {
		return false
	}
	l.noLongerWaiting(c)
	l.authenticated++
	return true
}

func (c *limitConn) Close() error {
	defer func() {
		c.listener.mu.Lock()
		defer c.listener.mu.Unlock()
		c.listener.forget(c)
	}()
	return c.Conn.Close()
}
