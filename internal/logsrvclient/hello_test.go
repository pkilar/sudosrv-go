package logsrvclient

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// A server that accepts and then says nothing is given up on, also when no
// connect timeout is configured.
func TestConnectBoundsASilentTLSServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }() // the dialled connection is never accepted

	done := make(chan error, 1)
	go func() {
		_, err := Connect(t.Context(), Config{UpstreamHost: ln.Addr().String(), UseTLS: true, ResponseTimeout: 300 * time.Millisecond})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connected to a server that never answered")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the TLS handshake with a silent server never returned")
	}
}

// Connect hands out a connection only once the server has greeted it, and a
// reply that is not a greeting never counts against the session still unsent.
func TestConnectRequiresServerHello(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply *pb.ServerMessage
		ok    bool
		text  string
		want  error
	}{
		{name: "hello", reply: &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}, ok: true},
		{name: "error", reply: &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "go away"}}, text: "go away"},
		{name: "shutdown", reply: &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: ShutdownReason}}, want: ErrServerShuttingDown},
		{name: "abort", reply: &pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: "not today"}}, text: "not today"},
		{name: "log id", reply: &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}, text: "not a ServerHello"},
		{name: "no type", reply: &pb.ServerMessage{}, text: "not a ServerHello"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				p := protocol.NewProcessor(c, c)
				if _, err := p.ReadClientMessage(); err != nil {
					return
				}
				if err := p.WriteServerMessage(tc.reply); err != nil {
					return
				}
				_, _ = p.ReadClientMessage()
			}()
			defer func() { _ = ln.Close(); <-done }()

			proc, err := Connect(t.Context(), Config{UpstreamHost: ln.Addr().String(), ConnectTimeout: 5 * time.Second})
			if proc != nil {
				_ = proc.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("Connect = %v", err)
			}
			if errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("a failed greeting was reported as a refused session: %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("Connect = %v, want %v", err, tc.want)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("Connect = %v, want it to say %q", err, tc.text)
			}
		})
	}
}
