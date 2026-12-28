// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// commitsATickLate runs the commit timer of a server of this project: it starts
// with the I/O, and each tick sends what had been stored at the one before.
func commitsATickLate(interval time.Duration) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		var (
			mu      sync.Mutex
			elapsed time.Duration
			timer   sync.WaitGroup
			start   sync.Once
		)
		done := make(chan struct{})
		defer timer.Wait()
		defer close(done)
		tick := func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			due, taken, sent := time.Duration(0), false, time.Duration(-1)
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
				}
				if taken && due > sent {
					if proc.WriteServerMessage(commitPointMsg(due)) != nil {
						return
					}
					sent = due
				}
				mu.Lock()
				due, taken = elapsed, true
				mu.Unlock()
			}
		}
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			if msg.GetAcceptMsg().GetExpectIobufs() {
				if proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}) != nil {
					return
				}
				continue
			}
			mu.Lock()
			elapsed = protocol.AddDelay(elapsed, protocol.DelayDuration(messageDelay(msg)))
			mu.Unlock()
			if messageDelay(msg) != nil {
				start.Do(func() { timer.Go(tick) })
			}
		}
	}
}

// A commit point from such an upstream arrives two intervals after the record it
// covers, with nothing before it to show progress, and the wait allows that on
// top of the response timeout.
func TestUnfinishedSessionWaitsOutAnUpstreamThatReportsATickLate(t *testing.T) {
	// Long enough that the margins below hold on a loaded machine.
	const interval = time.Second
	for name, msgs := range map[string][]*pb.ClientMessage{
		"one I/O record": {ioAccept(), secTtyout("a")},
		"several":        {ioAccept(), secTtyout("a"), secTtyout("b"), secTtyout("c")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := durabilityConfig(startExchangeUpstream(t, nil, commitsATickLate(interval)))
			// With one interval on top this would not reach the second tick.
			cfg.ResponseTimeout = interval / 2
			j := newParkedJournal(t, msgs...)
			content := readBytes(t, j.path)
			cfg.RelayCacheDirectory = j.dir

			ctx := context.WithValue(t.Context(), commitIntervalKey{}, interval)
			if err := FlushOrphanedFile(ctx, j.path, cfg); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireParkedAs(t, j.path, IncompleteSuffix, content)
		})
	}
}
