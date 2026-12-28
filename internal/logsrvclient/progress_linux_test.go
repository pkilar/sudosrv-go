// SPDX-License-Identifier: Apache-2.0
package logsrvclient

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// An acknowledgement that arrives just after a wait begins is counted from when
// it arrives: it does not buy a whole timeout more.
func TestReadCommitAtLeastEndsSoonAfterTheLastAcknowledgement(t *testing.T) {
	const timeout = time.Second
	up, cfg, peer := dialUpstreamPeer(t, 0, timeout)
	// More than the server's receive window, and less than the send buffer.
	msg := alertMessage(300 << 10)
	read := make(chan error, 1)
	go func() {
		time.Sleep(timeout / 4) // the data is still unacknowledged when the wait starts
		_, err := io.ReadFull(peer.conn, make([]byte, 4+proto.Size(msg)))
		read <- err
	}()
	if err := up.tcp.SetWriteBuffer(1 << 20); err != nil {
		t.Fatalf("SetWriteBuffer: %v", err)
	}
	write(t, up, msg)

	started := time.Now()
	err := ReadCommitAtLeast(t.Context(), up, cfg, time.Second)
	if waited := time.Since(started); !errors.Is(err, context.DeadlineExceeded) || waited > timeout*7/4 {
		t.Errorf("ReadCommitAtLeast = %v after %v, want context.DeadlineExceeded after about %v", err, waited, timeout*5/4)
	}
	if err := <-read; err != nil {
		t.Errorf("the server's reading: %v", err)
	}
}

// A server that is still taking the data has no commit point to send for it
// yet, and is waited for.
func TestReadCommitAtLeastWaitsWhileTheServerAcknowledges(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 500*time.Millisecond)
			if err := peer.tcp.SetReadBuffer(64 << 10); err != nil {
				t.Fatalf("SetReadBuffer: %v", err)
			}
			if err := up.tcp.SetWriteBuffer(1 << 20); err != nil {
				t.Fatalf("SetWriteBuffer: %v", err)
			}
			msg := alertMessage(1 << 20)
			served := make(chan error, 1)
			go func() {
				piece := make([]byte, 32<<10)
				for left := 4 + proto.Size(msg); left > 0; left -= len(piece) {
					time.Sleep(80 * time.Millisecond) // the slow server
					piece = piece[:min(left, cap(piece))]
					if _, err := io.ReadFull(peer.conn, piece); err != nil {
						served <- err
						return
					}
				}
				served <- peer.proc.WriteServerMessage(commitAt(time.Second))
			}()
			write(t, up, msg)

			started := time.Now()
			if err := ReadCommitAtLeast(t.Context(), up, cfg, time.Second); err != nil {
				t.Errorf("ReadCommitAtLeast = %v after %v, want nil", err, time.Since(started))
			}
			if waited := time.Since(started); waited <= cfg.ResponseTimeout {
				t.Errorf("waited %v, no longer than the timeout %v: the test shows nothing", waited, cfg.ResponseTimeout)
			}
			if err := <-served; err != nil {
				t.Errorf("the server: %v", err)
			}
		})
	}
}
