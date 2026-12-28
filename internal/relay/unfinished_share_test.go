// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

func journalsOf(t *testing.T, dir string, n int, msgs ...*pb.ClientMessage) []string {
	t.Helper()
	paths := make([]string, n)
	for i := range paths {
		paths[i] = filepath.Join(dir, uuid.NewV4().String()+".log")
		writeJournal(t, paths[i], msgs...)
	}
	return paths
}

func unfinishedWorkers() int {
	deliveries.mu.Lock()
	defer deliveries.mu.Unlock()
	return deliveries.unfinished
}

// finishedOnlyUpstream takes a whole session and never confirms any of one that
// has no ExitMessage, so delivering that one keeps its worker waiting.
func finishedOnlyUpstream(t *testing.T) string {
	t.Helper()
	return startExchangeUpstream(t, nil, func(proc protocol.Processor, _ net.Conn) {
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			switch {
			case msg.GetAcceptMsg() != nil:
				err = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			case msg.GetExitMsg() != nil:
				_ = proc.WriteServerMessage(commitPointMsg(time.Hour))
				return
			}
			if err != nil {
				return
			}
		}
	})
}

// A burst of abandoned sessions takes only its share of the delivery workers,
// so a finished session queued behind it is delivered at once.
func TestUnfinishedSessionsLeaveWorkersForFinishedOnes(t *testing.T) {
	const burst = maxDeliveries + 2
	cases := map[string]func(ctx context.Context, t *testing.T, cfg *config.RelayConfig, paths []string){
		"abandoned": func(ctx context.Context, _ *testing.T, cfg *config.RelayConfig, paths []string) {
			for _, path := range paths {
				deliverAbandoned(ctx, cfg, "id", path)
			}
		},
		"found at startup": func(ctx context.Context, t *testing.T, cfg *config.RelayConfig, paths []string) {
			go func() {
				if err := FlushOrphans(ctx, cfg, paths); err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("FlushOrphans: %v", err)
				}
			}()
		},
	}
	for name, queue := range cases {
		t.Run(name, func(t *testing.T) {
			WaitDeliveries()
			dir := t.TempDir()
			cfg := durabilityConfig(finishedOnlyUpstream(t))
			cfg.RelayCacheDirectory, cfg.ResponseTimeout = dir, time.Minute
			cfg.ReconnectAttempts = -1
			up := &switchedUpstream{}
			ctx, cancel := context.WithCancel(withDialer(t.Context(), up.dial))
			t.Cleanup(func() {
				cancel()
				WaitDeliveries()
			})

			unfinished := journalsOf(t, dir, burst, ioAccept(), secTtyout("output"))
			queue(ctx, t, cfg, unfinished)
			eventually(t, "their share to be in use", func() bool { return up.open.Load() == maxUnfinishedDeliveries })
			finished := journalsOf(t, dir, 1, ioAccept(), secTtyout("output"), exitMsg())
			queue(ctx, t, cfg, finished)

			eventually(t, "the finished session to be delivered", func() bool { return !exists(finished[0]) })
			if dials := up.dials.Load(); dials != maxUnfinishedDeliveries+1 {
				t.Errorf("connections made = %d, want %d: unfinished sessions took more than their share",
					dials, maxUnfinishedDeliveries+1)
			}
			if n := unfinishedWorkers(); n != maxUnfinishedDeliveries {
				t.Errorf("unfinished deliveries = %d, want %d", n, maxUnfinishedDeliveries)
			}
			cancel()
			WaitDeliveries()
			if n := unfinishedWorkers(); n != 0 {
				t.Errorf("unfinished deliveries after shutdown = %d, want 0", n)
			}
		})
	}
}

// The share is given back after each attempt, so every unfinished session gets
// its turn.
func TestEveryUnfinishedSessionGetsATurn(t *testing.T) {
	WaitDeliveries()
	const burst = 3 * maxDeliveries
	dir := t.TempDir()
	cfg := retryingConfig(dir, "127.0.0.1:1")
	cfg.MaxReconnectInterval = time.Hour
	up := &switchedUpstream{}
	up.down.Store(true)
	ctx, cancel := context.WithCancel(withDialer(t.Context(), up.dial))
	t.Cleanup(func() {
		cancel()
		WaitDeliveries()
	})

	paths := journalsOf(t, dir, burst, ioAccept(), secTtyout("output"))
	if err := FlushOrphans(ctx, cfg, paths); err == nil {
		t.Error("FlushOrphans succeeded with the upstream down")
	}
	if dials := up.dials.Load(); dials < burst {
		t.Errorf("dials = %d, want each of %d journals tried", dials, burst)
	}
	eventually(t, "the share to be given back", func() bool { return unfinishedWorkers() == 0 })
}
