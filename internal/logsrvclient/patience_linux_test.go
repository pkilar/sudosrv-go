// SPDX-License-Identifier: Apache-2.0

package logsrvclient

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// takeSlowly reads the client's stream a piece at a time, pausing before each,
// and closes once it has all of it.
func takeSlowly(peer upstream, piece int, pause time.Duration) <-chan error {
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, piece)
		for {
			time.Sleep(pause) // the slow server
			if _, err := io.ReadFull(peer.conn, buf); err != nil {
				_ = peer.conn.Close()
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					err = nil
				}
				done <- err
				return
			}
		}
	}()
	return done
}

// The server stores one record at a time, so what it needs grows with the
// journal: here far more than OperationTimeout.
func TestAwaitCloseAllowsForEveryRecord(t *testing.T) {
	up, cfg, peer := dialUpstreamPeer(t, 0, 200*time.Millisecond)
	const records = 20
	for range records {
		write(t, up, alertMessage(8))
	}
	read := make(chan error, 1)
	go func() {
		for range records {
			if _, err := peer.proc.ReadClientMessage(); err != nil {
				read <- err
				return
			}
			time.Sleep(50 * time.Millisecond) // one durable write
		}
		_, err := peer.proc.ReadClientMessage()
		_ = peer.conn.Close()
		if errors.Is(err, io.EOF) {
			err = nil
		}
		read <- err
	}()

	if err := AwaitClose(t.Context(), up, cfg); err != nil {
		t.Errorf("AwaitClose = %v, want nil", err)
	}
	if err := <-read; err != nil {
		t.Errorf("the server's reading: %v", err)
	}
}

// A server that is still taking data is waited for, however long the records
// alone would allow.
func TestAwaitCloseIsExtendedWhileTheServerAcknowledges(t *testing.T) {
	for name, version := range transports {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, version, 500*time.Millisecond)
			if err := peer.tcp.SetReadBuffer(64 << 10); err != nil {
				t.Fatalf("SetReadBuffer: %v", err)
			}
			if err := up.tcp.SetWriteBuffer(1 << 20); err != nil {
				t.Fatalf("SetWriteBuffer: %v", err)
			}
			taken := takeSlowly(peer, 32<<10, 80*time.Millisecond)
			write(t, up, alertMessage(1<<20))

			started := time.Now()
			if err := AwaitClose(t.Context(), up, cfg); err != nil {
				t.Errorf("AwaitClose = %v after %v, want nil", err, time.Since(started))
			}
			if waited, unextended := time.Since(started), cfg.ResponseTimeout+recordAllowance; waited <= unextended {
				t.Errorf("waited %v, no longer than the unextended %v: the test shows nothing", waited, unextended)
			}
			if err := <-taken; err != nil {
				t.Errorf("the server's reading: %v", err)
			}
		})
	}
}

func TestAwaitCloseGivesUpOnAStalledServer(t *testing.T) {
	cases := map[string]func(t *testing.T, up *upstreamConn, peer upstream){
		// Everything is acknowledged and read, and nothing more happens.
		"reads and never closes": func(t *testing.T, up *upstreamConn, peer upstream) {
			write(t, up, rejectMessage)
			go func() { _ = peer.readUntil(never) }()
		},
		"stops reading": func(t *testing.T, up *upstreamConn, peer upstream) {
			if err := peer.tcp.SetReadBuffer(4096); err != nil {
				t.Fatalf("SetReadBuffer: %v", err)
			}
			if err := up.tcp.SetWriteBuffer(1 << 20); err != nil {
				t.Fatalf("SetWriteBuffer: %v", err)
			}
			write(t, up, alertMessage(250<<10))
		},
	}
	for name, stallServer := range cases {
		t.Run(name, func(t *testing.T) {
			up, cfg, peer := dialUpstreamPeer(t, 0, 300*time.Millisecond)
			stallServer(t, up, peer)

			started := time.Now()
			requireNotTaken(t, AwaitClose(t.Context(), up, cfg))
			// 400ms of budget, and at most a renewal or two for what the
			// kernel took into its window.
			if waited := time.Since(started); waited > 5*time.Second {
				t.Errorf("gave up after %v", waited)
			}
		})
	}
}

func TestAwaitCloseStopsWhenTheContextEnds(t *testing.T) {
	up, cfg, _ := dialUpstreamPeer(t, 0, time.Hour)
	write(t, up, rejectMessage)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	if err := AwaitClose(ctx, up, cfg); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("AwaitClose = %v, want context.DeadlineExceeded", err)
	}
}
