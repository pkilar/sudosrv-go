// SPDX-License-Identifier: Apache-2.0

package logsrvclient_test

import (
	"errors"
	"io"
	"net"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"testing"
)

// connectTo opens a connection to a server that does the handshake, reads until
// the client stops sending, and then runs answer.
func connectTo(t *testing.T, answer func(protocol.Processor)) (protocol.Processor, logsrvclient.Config) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		proc := protocol.NewProcessor(conn, conn)
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		if err := proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}); err != nil {
			return
		}
		for {
			if _, err := proc.ReadClientMessage(); err != nil {
				break
			}
		}
		answer(proc)
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	cfg := logsrvclient.Config{UpstreamHost: ln.Addr().String()}
	proc, err := logsrvclient.Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = proc.Close() }) // runs first, ending the server's read
	return proc, cfg
}

func TestAwaitCloseReportsWhatTheServerDid(t *testing.T) {
	t.Run("closed", func(t *testing.T) {
		proc, cfg := connectTo(t, func(protocol.Processor) {})
		if err := logsrvclient.AwaitClose(t.Context(), proc, cfg); err != nil {
			t.Errorf("AwaitClose = %v, want nil", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		proc, cfg := connectTo(t, func(p protocol.Processor) {
			_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "disk full"}})
		})
		if err := logsrvclient.AwaitClose(t.Context(), proc, cfg); !errors.Is(err, logsrvclient.ErrUpstreamRejected) {
			t.Errorf("AwaitClose = %v, want ErrUpstreamRejected", err)
		}
	})
	t.Run("not from Connect", func(t *testing.T) {
		proc := protocol.NewProcessor(new(net.Buffers), io.Discard)
		if err := logsrvclient.AwaitClose(t.Context(), proc, logsrvclient.Config{}); err == nil {
			t.Error("AwaitClose succeeded on a processor it cannot half-close")
		}
	})
}
