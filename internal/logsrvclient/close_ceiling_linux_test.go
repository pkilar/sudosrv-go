// SPDX-License-Identifier: Apache-2.0

package logsrvclient

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// A server that never closes must not hold its caller for as long as the record
// count allows.
func TestAwaitCloseHasACeiling(t *testing.T) {
	const ceiling = 1500 * time.Millisecond
	cases := map[string]func(t *testing.T, up *upstreamConn, peer upstream){
		// 2,000 records allow for 200 seconds.
		"many records, reads and never closes": func(t *testing.T, up *upstreamConn, peer upstream) {
			go func() { _, _ = io.Copy(io.Discard, peer.conn) }()
			for range 2000 {
				write(t, up, alertMessage(8))
			}
		},
		"keeps sending and never closes": func(t *testing.T, up *upstreamConn, peer upstream) {
			go func() { _, _ = io.Copy(io.Discard, peer.conn) }()
			done := make(chan struct{})
			go func() {
				defer close(done)
				msg := &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{TvSec: 1}}}
				for peer.proc.WriteServerMessage(msg) == nil {
					time.Sleep(time.Millisecond)
				}
			}()
			t.Cleanup(func() {
				_ = peer.conn.Close()
				<-done
			})
			for range 2000 {
				write(t, up, alertMessage(8))
			}
		},
	}
	for name, serve := range cases {
		for transport, version := range transports {
			t.Run(name+"/"+transport, func(t *testing.T) {
				up, cfg, peer := dialUpstreamPeer(t, version, 500*time.Millisecond)
				serve(t, up, peer)
				ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), closeCeilingKey{}, ceiling), 30*time.Second)
				defer cancel()

				started := time.Now()
				err := AwaitClose(ctx, up, cfg)
				if err == nil || errors.Is(err, ErrUpstreamRejected) {
					t.Fatalf("AwaitClose = %v, want an error that keeps the session", err)
				}
				if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, errUnacknowledged) {
					t.Errorf("AwaitClose = %v, want it to have run out of time", err)
				}
				if waited := time.Since(started); waited < ceiling || waited > 10*ceiling {
					t.Errorf("waited %v, want about %v", waited, ceiling)
				}
			})
		}
	}
}

// Data the server goes on acknowledging extends the wait, but not for ever: a
// server can take a byte at a time for as long as it likes.
func TestAcknowledgedDataDoesNotExtendTheWaitPastTheCeiling(t *testing.T) {
	up, _, peer := dialUpstreamPeer(t, 0, time.Minute)
	write(t, up, alertMessage(8))
	if _, err := peer.proc.ReadClientMessage(); err != nil {
		t.Fatalf("read: %v", err)
	}
	for start := time.Now(); bytesAcked(up.tcp) == 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("nothing was acknowledged")
		}
	}
	p := newPatience(up.tcp, 30*time.Second, 1, time.Minute)
	budget := p.deadline
	// As if all of it had been acknowledged since the last look.
	p.acked, p.renewal = 0, 45*time.Second
	if got := p.renew(); !got.After(budget) || got.After(p.limit) {
		t.Errorf("renewed deadline is %v after the budget, want later and no later than the ceiling", got.Sub(budget))
	}
	p.acked, p.renewal = 0, time.Hour
	if got := p.renew(); !got.Equal(p.limit) {
		t.Errorf("renewed deadline is %v past the ceiling", got.Sub(p.limit))
	}
}
