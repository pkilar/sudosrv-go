// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/close.go
package logsrvclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync/atomic"

	"google.golang.org/protobuf/proto"
)

// upstreamConn is the Processor Connect returns. It keeps hold of the
// connection so that AwaitClose can finish the exchange on it.
type upstreamConn struct {
	protocol.Processor
	conn net.Conn
	// raw is the TCP connection underneath conn when conn is TLS, else nil.
	raw *eofRecorder
	// tcp is the socket itself, whether or not TLS runs over it.
	tcp *net.TCPConn
	// endedEarly records that the server had already ended its side of the
	// connection when a message was written to it.
	endedEarly atomic.Bool
	// accepted records that a session has been opened, by an AcceptMessage or a
	// RestartMessage, and complete that the message ending the exchange has: an ExitMessage, or a
	// RejectMessage with no session open.
	accepted, complete atomic.Bool
	// records counts the messages written, which the wait for the server to
	// close grows with.
	records atomic.Int64
}

func (u *upstreamConn) WriteClientMessage(msg *pb.ClientMessage) error {
	u.note(msg)
	return u.Processor.WriteClientMessage(msg)
}

func (u *upstreamConn) WriteClientMessageContext(ctx context.Context, msg *pb.ClientMessage) error {
	u.note(msg)
	return u.Processor.WriteClientMessageContext(ctx, msg)
}

// note records what a message about to be written says of the exchange.
func (u *upstreamConn) note(msg *pb.ClientMessage) {
	u.noteEndedEarly()
	u.records.Add(1)
	switch msg.GetType().(type) {
	case *pb.ClientMessage_AcceptMsg, *pb.ClientMessage_RestartMsg:
		// Either opens a session, in which a reject is a sub-command's.
		u.accepted.Store(true)
	case *pb.ClientMessage_ExitMsg:
		u.complete.Store(true)
	case *pb.ClientMessage_RejectMsg:
		if !u.accepted.Load() {
			u.complete.Store(true)
		}
	}
}

// endStream tells the server that nothing more is coming.
//
// Over TLS, a server closes on its own once the exchange is complete, possibly
// before a close_notify reaches it. It would answer that with a reset, which is
// indistinguishable from one that discarded the records. A bare FIN draws no
// reset, so then only the TCP stream is ended. A server still waiting for more
// is sent close_notify too: released sudo_logsrvd waits after an alert, and
// takes an end without it for an error.
func (u *upstreamConn) endStream() error {
	if u.raw == nil {
		half, ok := u.conn.(interface{ CloseWrite() error })
		if !ok {
			return fmt.Errorf("cannot half-close a %T", u.conn)
		}
		return half.CloseWrite()
	}
	if !u.complete.Load() {
		tlsConn, ok := u.conn.(*tls.Conn)
		if !ok {
			return fmt.Errorf("cannot half-close a %T", u.conn)
		}
		if err := tlsConn.CloseWrite(); err != nil {
			return err
		}
	}
	// An acknowledged FIN stands for everything sent before it.
	return u.tcp.CloseWrite()
}

// noteEndedEarly looks, before a message is written, for the end of the server's
// stream. One that is already there cannot be the server's answer to that
// message.
func (u *upstreamConn) noteEndedEarly() {
	if u.tcp != nil && !u.endedEarly.Load() && peerHasEnded(u.tcp) {
		u.endedEarly.Store(true)
	}
}

// eofRecorder remembers that the peer closed the TCP connection.
type eofRecorder struct {
	net.Conn
	sawEOF atomic.Bool
}

func (r *eofRecorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		r.sawEOF.Store(true)
	}
	return n, err
}

// dialTLS is tls.Dialer.DialContext with the TCP connection wrapped. crypto/tls
// reports the end of a session the same way whether the peer sent close_notify
// or only closed TCP, and anyone on the path can do the latter. The layer below
// tells them apart: close_notify is read without ever reaching the TCP EOF.
func dialTLS(ctx context.Context, dialer *net.Dialer, addr string, config *tls.Config) (net.Conn, *eofRecorder, error) {
	// As in tls.Dialer, the timeout covers the handshake too.
	if dialer.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialer.Timeout)
		defer cancel()
	}
	tcp, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, nil, errors.Join(err, tcp.Close())
		}
		config = config.Clone()
		config.ServerName = host
	}
	raw := &eofRecorder{Conn: tcp}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, nil, errors.Join(err, tcp.Close())
	}
	return conn, raw, nil
}

// connectionOf finds the connection Connect opened under proc, looking through
// decorators that have an Unwrap method.
func connectionOf(proc protocol.Processor) (*upstreamConn, bool) {
	for {
		switch p := proc.(type) {
		case *upstreamConn:
			return p, true
		case interface{ Unwrap() protocol.Processor }:
			proc = p.Unwrap()
		default:
			return nil, false
		}
	}
}

// AwaitClose ends an exchange: it ends its side of the stream and reads until
// the server closes the connection. It is all the answer there is for an
// event-only session, which the server never acknowledges, and for an
// ExitMessage, which a commit point does not show to be stored. proc must come
// from Connect and have been sent everything.
//
// A nil error means the server closed without refusing, after its TCP stack had
// acknowledged everything sent to it, the end of the stream included. Writing
// the last record only proves it reached the local send buffer, so a caller must
// not delete its copy before this. A server that refuses yields
// ErrUpstreamRejected. A reset, a cut-off reply, a TLS connection closed without
// close_notify, a server that ended its side before the last message was
// written, one that is shutting down (ErrServerShuttingDown), one that has not
// acknowledged everything, or one that has not closed in time yields some other
// error, and the session must be sent again.
//
// The server has OperationTimeout, and recordAllowance more for each message
// written, to take them and close. On Linux that is extended by
// OperationTimeout for as long as it goes on acknowledging data. Neither takes
// the wait past closeWaitCeiling, or OperationTimeout if that is longer.
//
// Only Linux shows what the peer has acknowledged and whether it had ended its
// side early. On other systems a clean close is accepted when no reset follows
// it within a second, which catches a server that closed without reading but not
// one that only half-closed, or one behind a proxy.
//
// The protocol has no acknowledgement for these sessions, so a server that
// received everything and then failed to store it cannot be told from one that
// stored it.
func AwaitClose(ctx context.Context, proc protocol.Processor, cfg Config) error {
	up, ok := connectionOf(proc)
	if !ok {
		return fmt.Errorf("cannot half-close a %T: it was not opened by Connect", proc)
	}
	// One wait for the whole exchange, however much the server sends.
	wait := newPatience(up.tcp, cfg.OperationTimeout(), up.records.Load(), closeCeiling(ctx))
	if err := up.conn.SetReadDeadline(wait.deadline); err != nil {
		return fmt.Errorf("set deadline for the server to close: %w", err)
	}

	// Read even if this fails: the server's refusal may already be waiting.
	halfErr := up.endStream()
	stop := wait.watch(ctx, up.conn)
	defer stop()

	for {
		data, err := readFrame(up.conn)
		if errors.Is(err, io.EOF) {
			if halfErr != nil {
				return fmt.Errorf("half-close connection to server: %w", halfErr)
			}
			if up.raw != nil && up.raw.sawEOF.Load() {
				return fmt.Errorf("server closed the connection without ending the TLS session: %w", io.ErrUnexpectedEOF)
			}
			if up.endedEarly.Load() {
				return fmt.Errorf("server closed the connection before everything was sent to it: %w", io.ErrUnexpectedEOF)
			}
			// close_notify comes ahead of the server's FIN, or of the reset
			// it sends instead when it closes without having read everything.
			if up.raw != nil {
				if _, err := io.Copy(io.Discard, up.raw); err != nil {
					return fmt.Errorf("server did not close the connection cleanly: %w", errors.Join(err, ctx.Err()))
				}
			}
			stop() // the watcher is done with wait
			if err := awaitReceipt(ctx, wait); err != nil {
				return fmt.Errorf("server closed the connection without taking everything sent to it: %w", err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("server did not close the connection cleanly: %w", errors.Join(err, ctx.Err()))
		}
		msg := &pb.ServerMessage{}
		if err := proto.Unmarshal(data, msg); err != nil {
			return fmt.Errorf("unreadable reply from server: %w", err)
		}
		switch m := msg.Type.(type) {
		case *pb.ServerMessage_Error:
			return serverError(m.Error)
		case *pb.ServerMessage_Abort:
			return fmt.Errorf("%w (abort): %s", ErrUpstreamRejected, m.Abort)
		}
	}
}
