// SPDX-License-Identifier: Apache-2.0

package logsrvclient

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
	"time"
)

// upstream is the server's side of one connection opened by Connect, driven by
// the test.
type upstream struct {
	proc protocol.Processor
	conn net.Conn
	tcp  *net.TCPConn
	// under is the TCP connection TLS reads through, nil for plaintext.
	under *eofRecorder
}

// endStream ends the server's side of the stream and keeps reading possible.
func (u upstream) endStream(t *testing.T) {
	t.Helper()
	if secured, ok := u.conn.(*tls.Conn); ok {
		if err := secured.CloseWrite(); err != nil {
			t.Errorf("end the TLS session: %v", err)
		}
	}
	if err := u.tcp.CloseWrite(); err != nil {
		t.Errorf("end the TCP stream: %v", err)
	}
}

// readUntil reads messages until one satisfies last or the stream fails, and
// returns that failure.
func (u upstream) readUntil(last func(*pb.ClientMessage) bool) error {
	for {
		msg, err := u.proc.ReadClientMessage()
		if err != nil || last(msg) {
			return err
		}
	}
}

func never(*pb.ClientMessage) bool { return false }

var transports = map[string]uint16{"plaintext": 0, "TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13}

// dialUpstreamPeer connects to a listener and returns both ends once the hello
// exchange is over.
func dialUpstreamPeer(t *testing.T, version uint16, timeout time.Duration) (*upstreamConn, Config, upstream) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := Config{UpstreamHost: ln.Addr().String(), ResponseTimeout: timeout}
	var serverTLS *tls.Config
	if version != 0 {
		ca := newTestCA(t, "receipt CA")
		serverTLS = &tls.Config{Certificates: []tls.Certificate{ca.server(t, loopback, nil)}, MinVersion: version, MaxVersion: version}
		cfg.UseTLS, cfg.TLSCACertFile, cfg.TLSMinVersion = true, ca.bundle(t), "1.2"
	}

	peers := make(chan upstream, 1)
	go func() {
		defer close(peers)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			t.Errorf("accepted a %T, not a TCP connection", conn)
			return
		}
		var under *eofRecorder
		if serverTLS != nil {
			under = &eofRecorder{Conn: conn}
			conn = tls.Server(under, serverTLS)
		}
		proc := protocol.NewProcessor(conn, conn)
		if _, err := proc.ReadClientMessage(); err != nil {
			t.Errorf("read ClientHello: %v", err)
			return
		}
		hello := &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}
		if err := proc.WriteServerMessage(hello); err != nil {
			t.Errorf("write ServerHello: %v", err)
			return
		}
		peers <- upstream{proc: proc, conn: conn, tcp: tcp, under: under}
	}()
	proc, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = proc.Close() })
	peer, ok := <-peers
	if !ok {
		t.Fatal("the server did not complete the handshake")
	}
	t.Cleanup(func() { _ = peer.conn.Close() })
	up, ok := proc.(*upstreamConn)
	if !ok {
		t.Fatalf("Connect returned a %T", proc)
	}
	return up, cfg, peer
}

func alertMessage(size int) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1}, Reason: string(make([]byte, size)),
	}}}
}

var (
	rejectMessage = &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{Reason: "no"}}}
	acceptMessage = &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{}}}
	exitMessage   = &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}
)

func write(t *testing.T, up *upstreamConn, msgs ...*pb.ClientMessage) {
	t.Helper()
	for _, m := range msgs {
		if err := up.WriteClientMessageContext(t.Context(), m); err != nil {
			t.Fatalf("write %T: %v", m.Type, err)
		}
	}
}

// requireNotTaken fails unless err keeps the caller's copy for another attempt.
func requireNotTaken(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("AwaitClose succeeded for records the server cannot be shown to have taken")
	}
	if errors.Is(err, ErrUpstreamRejected) {
		t.Fatalf("AwaitClose = %v, want a failure that is retried", err)
	}
}

func TestAwaitCloseWhenTheServerEndedBeforeTheRecordWasSent(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 5*time.Second)
			peer.endStream(t)
			for !peerHasEnded(up.tcp) {
				if t.Context().Err() != nil {
					t.Fatal("the server's end of stream never arrived")
				}
				time.Sleep(time.Millisecond) // the FIN is in flight
			}
			write(t, up, rejectMessage)

			err := AwaitClose(t.Context(), up, cfg)
			requireNotTaken(t, err)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("AwaitClose = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}

// stall sends a record far larger than the server's window and ends the server's
// stream without reading it.
func stall(t *testing.T, up *upstreamConn, peer upstream) {
	t.Helper()
	if err := peer.tcp.SetReadBuffer(4096); err != nil {
		t.Fatalf("SetReadBuffer: %v", err)
	}
	if err := up.tcp.SetWriteBuffer(1 << 20); err != nil {
		t.Fatalf("SetWriteBuffer: %v", err)
	}
	write(t, up, alertMessage(250<<10))
	peer.endStream(t)
}

func TestAwaitCloseWaitsForTheRecordsToBeAcknowledged(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 500*time.Millisecond)
			stall(t, up, peer)

			err := AwaitClose(t.Context(), up, cfg)
			requireNotTaken(t, err)
			if !errors.Is(err, errUnacknowledged) {
				t.Errorf("AwaitClose = %v, want errUnacknowledged", err)
			}
		})
	}
}

func TestAwaitCloseSeesAResetThatFollowsTheEndOfStream(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 10*time.Second)
			stall(t, up, peer)
			result := make(chan error, 1)
			go func() { result <- AwaitClose(t.Context(), up, cfg) }()
			// Either order fails; the pause makes it the reset of a waiting caller.
			time.Sleep(100 * time.Millisecond)
			if err := peer.tcp.Close(); err != nil { // unread data, so a reset
				t.Fatalf("close: %v", err)
			}

			err := <-result
			requireNotTaken(t, err)
			if _, ok := errors.AsType[syscall.Errno](err); !ok {
				t.Errorf("AwaitClose = %v, want the socket's error", err)
			}
		})
	}
}

// A server that stops reading and closes sends its FIN and then a reset. The
// records are acknowledged by then, so only the reset tells.
func TestAwaitCloseWhenTheServerClosesWithoutReading(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 5*time.Second)
			write(t, up, rejectMessage)
			if _, err := io.ReadFull(peer.tcp, make([]byte, 1)); err != nil {
				t.Fatalf("wait for the record: %v", err)
			}
			if err := peer.tcp.CloseWrite(); err != nil {
				t.Fatalf("end the stream: %v", err)
			}
			if err := peer.tcp.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			requireNotTaken(t, AwaitClose(t.Context(), up, cfg))
		})
	}
}

// The end of the TLS session comes ahead of the close of the connection, and so
// ahead of the reset of a server that closes without having read everything.
// Everything is acknowledged by then.
func TestAwaitCloseSeesAResetBehindTheEndOfTheTLSSession(t *testing.T) {
	for name, version := range transports {
		if version == 0 {
			continue
		}
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 10*time.Second)
			write(t, up, rejectMessage)
			if _, err := io.ReadFull(peer.tcp, make([]byte, 1)); err != nil {
				t.Fatalf("wait for the record: %v", err)
			}
			secured, ok := peer.conn.(*tls.Conn)
			if !ok {
				t.Fatalf("the server's side is a %T, not TLS", peer.conn)
			}
			if err := secured.CloseWrite(); err != nil {
				t.Fatalf("end the TLS session: %v", err)
			}
			closed := make(chan error, 1)
			go func() {
				time.Sleep(100 * time.Millisecond) // the client is waiting by then
				closed <- peer.tcp.Close()
			}()

			err := AwaitClose(t.Context(), up, cfg)
			requireNotTaken(t, err)
			if _, ok := errors.AsType[syscall.Errno](err); !ok {
				t.Errorf("AwaitClose = %v, want the socket's error", err)
			}
			if err := <-closed; err != nil {
				t.Fatalf("close: %v", err)
			}
		})
	}
}

func TestAServerThatIsShuttingDownHasNotRefused(t *testing.T) {
	notice := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: ShutdownReason}}
	readers := map[string]func(*testing.T, *upstreamConn, Config) error{
		"AwaitClose": func(t *testing.T, up *upstreamConn, cfg Config) error {
			return AwaitClose(t.Context(), up, cfg)
		},
		"ReadAck": func(t *testing.T, up *upstreamConn, cfg Config) error {
			return ReadAck(t.Context(), up, cfg, false)
		},
		"ReadCommitAtLeast": func(t *testing.T, up *upstreamConn, cfg Config) error {
			return ReadCommitAtLeast(t.Context(), up, cfg, time.Second)
		},
	}
	for name, read := range readers {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, 0, 5*time.Second)
			write(t, up, acceptMessage)
			if err := peer.proc.WriteServerMessage(notice); err != nil {
				t.Fatalf("write the notice: %v", err)
			}
			if err := peer.tcp.CloseWrite(); err != nil {
				t.Fatalf("end the stream: %v", err)
			}

			err := read(t, up, cfg)
			if !errors.Is(err, ErrServerShuttingDown) || errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("%s = %v, want ErrServerShuttingDown and no refusal", name, err)
			}
		})
	}
}

// The server closes as soon as it has the message that ends the exchange, before
// the client has ended its own stream. Nothing sent after that message may draw
// a reset.
func TestAwaitCloseAfterAServerThatClosesOnTheLastMessage(t *testing.T) {
	exchanges := map[string][]*pb.ClientMessage{
		"accept and exit": {acceptMessage, exitMessage},
		"lone reject":     {rejectMessage},
	}
	for transport, version := range transports {
		for name, msgs := range exchanges {
			t.Run(transport+" "+name, func(t *testing.T) {
				up, cfg, peer := dialUpstreamPeer(t, version, 5*time.Second)
				write(t, up, msgs...)
				for range msgs {
					if _, err := peer.proc.ReadClientMessage(); err != nil {
						t.Fatalf("read: %v", err)
					}
				}
				closed := make(chan error, 1)
				go func() {
					time.Sleep(100 * time.Millisecond) // the client's end arrives first
					closed <- peer.conn.Close()
				}()

				if err := AwaitClose(t.Context(), up, cfg); err != nil {
					t.Errorf("AwaitClose = %v, want nil", err)
				}
				if err := <-closed; err != nil {
					t.Logf("server close: %v", err)
				}
			})
		}
	}
}

// Released sudo_logsrvd waits for the end of the stream after an alert, and a
// session still open needs one too. Both get a properly ended stream.
func TestAwaitCloseEndsTheStreamForAServerThatIsWaiting(t *testing.T) {
	exchanges := map[string][]*pb.ClientMessage{
		"lone alert":        {alertMessage(8)},
		"accept, no exit":   {acceptMessage},
		"accept and reject": {acceptMessage, rejectMessage},
	}
	for transport, version := range transports {
		for name, msgs := range exchanges {
			t.Run(transport+" "+name, func(t *testing.T) {
				up, cfg, peer := dialUpstreamPeer(t, version, 5*time.Second)
				write(t, up, msgs...)
				ended := make(chan error, 1)
				go func() {
					ended <- peer.readUntil(never)
					_ = peer.conn.Close()
				}()

				if err := AwaitClose(t.Context(), up, cfg); err != nil {
					t.Errorf("AwaitClose = %v, want nil", err)
				}
				if err := <-ended; !errors.Is(err, io.EOF) {
					t.Errorf("the server's stream ended with %v, want EOF", err)
				}
				// Go's TLS takes a bare FIN for EOF too, OpenSSL does not: the
				// close_notify must have been read before the TCP stream ended.
				if peer.under != nil && peer.under.sawEOF.Load() {
					t.Error("the server's TLS session was not ended before the TCP stream")
				}
			})
		}
	}
}
