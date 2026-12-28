// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/close.go

package connection

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
)

// Over TLS, a close that ends the session with close_notify is an answer. A
// client that is owed no other one, for an ExitMessage, an event-only session or
// a reject, takes it to say that the server has all of the exchange, and the
// relay and logsh then delete their copy. Anyone on the network path can end the
// client's stream early without holding a key, so the server ends the TLS
// session only when the exchange is finished with and stored, when it has told
// the client why it is closing, or when the client ended the TLS session first.
// Every other connection is closed beneath TLS. Plaintext has no authentic
// close, and there both are the same.

// streamEndRecorder is implemented by a connection beneath TLS that remembers
// whether the peer's TCP stream has ended. crypto/tls reports close_notify and
// a bare end of the stream alike, and the second is anyone's to send.
// close_notify is read without ever reaching the end of the stream.
type streamEndRecorder interface{ StreamEnded() bool }

// clientEndedSession reports whether a failed read means that the client ended
// the TLS session, and so has sent everything it is going to and had it read.
// Without a streamEndRecorder that cannot be told, and the answer is no.
func (h *Handler) clientEndedSession(readErr error) bool {
	tlsConn, ok := h.conn.(*tls.Conn)
	if !ok || !errors.Is(readErr, io.EOF) {
		return false
	}
	recorder, ok := tlsConn.NetConn().(streamEndRecorder)
	return ok && !recorder.StreamEnded()
}

// Sever closes a connection without ending its TLS session, so that the peer
// cannot take the close for an answer.
func Sever(conn net.Conn) error {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		return tlsConn.NetConn().Close()
	}
	return conn.Close()
}

// closeConnection closes the connection: with the TLS session ended if the
// client may take that for the end of its exchange, and severed otherwise.
func (h *Handler) closeConnection(answered bool) error {
	if !answered {
		return Sever(h.conn)
	}
	return h.processor.Close()
}
