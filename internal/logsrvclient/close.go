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
	"time"

	"google.golang.org/protobuf/proto"
)

// upstreamConn is the Processor Connect returns. It keeps hold of the
// connection so that AwaitClose can finish the exchange on it.
type upstreamConn struct {
	protocol.Processor
	conn net.Conn
	// raw is the TCP connection underneath conn when conn is TLS, else nil.
	raw *eofRecorder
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

// AwaitClose ends an exchange the server never acknowledges, which is how an
// event-only session goes: it tells the server nothing more is coming and reads
// until the server closes the connection. proc must come from Connect and have
// been sent everything.
//
// A nil error means the server closed without refusing. Writing the last record
// only proves it reached the local send buffer, so a caller must not delete its
// copy before this. A server that refuses yields ErrUpstreamRejected; a reset,
// a cut-off reply, a TLS connection closed without close_notify or a server that
// has not closed within OperationTimeout yields some other error, and the
// session must be sent again.
func AwaitClose(ctx context.Context, proc protocol.Processor, cfg Config) error {
	up, ok := proc.(*upstreamConn)
	if !ok {
		return fmt.Errorf("cannot half-close a %T: it was not opened by Connect", proc)
	}
	half, ok := up.conn.(interface{ CloseWrite() error })
	if !ok {
		return fmt.Errorf("cannot half-close a %T", up.conn)
	}

	// One budget for the whole wait, however much the server sends.
	if err := up.conn.SetReadDeadline(time.Now().Add(cfg.OperationTimeout())); err != nil {
		return fmt.Errorf("set deadline for the server to close: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = up.conn.SetReadDeadline(time.Now()) })
	defer stop()

	// Read even if this fails: the server's refusal may already be waiting.
	halfErr := half.CloseWrite()

	for {
		data, err := readFrame(up.conn)
		if errors.Is(err, io.EOF) {
			if halfErr != nil {
				return fmt.Errorf("half-close connection to server: %w", halfErr)
			}
			if up.raw != nil && up.raw.sawEOF.Load() {
				return fmt.Errorf("server closed the connection without ending the TLS session: %w", io.ErrUnexpectedEOF)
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
			return fmt.Errorf("%w: %s", ErrUpstreamRejected, m.Error)
		case *pb.ServerMessage_Abort:
			return fmt.Errorf("%w (abort): %s", ErrUpstreamRejected, m.Abort)
		}
	}
}
