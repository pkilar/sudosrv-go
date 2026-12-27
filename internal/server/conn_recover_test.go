// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"sudosrv/internal/metrics"
)

func TestRecoverConnection(t *testing.T) {
	captureLogs(t)

	tests := []struct {
		name string
		// run stands in for a connection goroutine's body.
		run        func(net.Conn)
		wantCounts int64
		wantClosed bool
	}{
		{"no panic", func(net.Conn) {}, 0, false},
		{"string panic", func(net.Conn) { panic("boom") }, 1, true},
		{"runtime error", func(net.Conn) {
			var p *struct{ n int }
			p.n++
		}, 1, true},
		{"panic after the connection was closed", func(c net.Conn) {
			_ = c.Close()
			panic(errors.New("boom"))
		}, 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			defer func() { _ = conn.Close() }()
			before := metrics.Global.GetConnectionPanics()

			func() {
				defer recoverConnection(conn)
				tc.run(conn)
			}()

			if got := metrics.Global.GetConnectionPanics() - before; got != tc.wantCounts {
				t.Errorf("connection_panics moved by %d, want %d", got, tc.wantCounts)
			}
			// With its deadline already past, a read on the peer reports EOF
			// for a closed connection and a timeout for an open one.
			// A pipe whose other end is closed refuses the deadline itself.
			if err := peer.SetReadDeadline(time.Now().Add(-time.Second)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			_, err := peer.Read(make([]byte, 1))
			if closed := errors.Is(err, io.EOF); closed != tc.wantClosed {
				t.Errorf("connection closed = %v (peer read error %v), want %v", closed, err, tc.wantClosed)
			}
		})
	}
}
