// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"
)

// switchedUpstream is an upstream a test can take down. It counts the
// connections open at once, a dial in progress included.
type switchedUpstream struct {
	down  atomic.Bool
	stall chan struct{} // while down, nil fails a dial at once, else it hangs

	open, peak, dials atomic.Int32
}

type countedProcessor struct {
	protocol.Processor
	closed func()
}

func (p countedProcessor) Unwrap() protocol.Processor { return p.Processor }

func (p countedProcessor) Close() error {
	defer p.closed()
	return p.Processor.Close()
}

func (u *switchedUpstream) dial(ctx context.Context, cfg *config.RelayConfig) (protocol.Processor, error) {
	u.dials.Add(1)
	now := u.open.Add(1)
	for p := u.peak.Load(); now > p && !u.peak.CompareAndSwap(p, now); p = u.peak.Load() {
	}
	release := sync.OnceFunc(func() { u.open.Add(-1) })
	if u.down.Load() {
		defer release()
		if u.stall != nil {
			select {
			case <-u.stall:
			case <-ctx.Done():
			}
		}
		return nil, errors.New("upstream is down")
	}
	proc, err := connectToUpstream(ctx, cfg)
	if err != nil {
		release()
		return nil, err
	}
	return countedProcessor{Processor: proc, closed: release}, nil
}

func deliveryGoroutines() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "relay.(*deliveryPool).work(")
}

func queueSizes() (ready, delayed int) {
	deliveries.mu.Lock()
	defer deliveries.mu.Unlock()
	return len(deliveries.ready), len(deliveries.delayed)
}

// postponeDelayed puts every waiting attempt off, so that only cancellation can
// end the wait within a test.
func postponeDelayed(by time.Duration) {
	deliveries.mu.Lock()
	defer deliveries.mu.Unlock()
	for _, d := range deliveries.delayed {
		d.due = time.Now().Add(by)
	}
	deliveries.dispatchLocked()
}

// completedSessions runs n whole I/O sessions, each with output of its own, and
// returns them with their journals as they stood when the client left.
func completedSessions(ctx context.Context, t *testing.T, cfg *config.RelayConfig, n int, onDone func()) ([]*Session, [][]byte) {
	t.Helper()
	var (
		sessions []*Session
		journals [][]byte
	)
	for i := range n {
		s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, onDone)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		t.Cleanup(func() {
			s.cancel()
			s.Wait()
		})
		for _, msg := range []*pb.ClientMessage{ioAccept(), secTtyout(fmt.Sprintf("session-%d", i)), exitMsg()} {
			if _, err := s.HandleClientMessage(msg); err != nil {
				t.Fatalf("%T: %v", msg.Type, err)
			}
		}
		journals = append(journals, readBytes(t, s.cacheFileName))
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		sessions = append(sessions, s)
	}
	return sessions, journals
}

// requireEachDeliveredOnce reads n exchanges off got and checks that they are
// the n sessions of completedSessions, whole.
func requireEachDeliveredOnce(t *testing.T, got <-chan []*pb.ClientMessage, n int) {
	t.Helper()
	seen := map[string]int{}
	for range n {
		records := receive(t, got)
		if len(records) != 3 || records[2].GetExitMsg() == nil {
			t.Fatalf("upstream got %v, want a whole session", records)
		}
		seen[string(records[1].GetTtyoutBuf().GetData())]++
	}
	for i := range n {
		if name := fmt.Sprintf("session-%d", i); seen[name] != 1 {
			t.Errorf("%s reached the upstream %d times", name, seen[name])
		}
	}
	select {
	case extra := <-got:
		t.Errorf("one delivery too many: %v", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestOutageHoldsNoMoreThanThePoolOfGoroutines(t *testing.T) {
	WaitDeliveries()
	resetJournalCounts(t)
	const n = 10 * maxDeliveries
	got := make(chan []*pb.ClientMessage, 2*n)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	up := &switchedUpstream{stall: make(chan struct{})}
	up.down.Store(true)
	before := runtime.NumGoroutine()

	// Dials that hang, as against a black hole.
	sessions, journals := completedSessions(withDialer(t.Context(), up.dial), t, cfg, n, nil)
	eventually(t, "the pool to fill", func() bool { return up.open.Load() == maxDeliveries })
	// The pool's workers are all that is left: the sessions' runners end.
	eventually(t, "the runners to end", func() bool { return runtime.NumGoroutine() <= before+maxDeliveries+2 })
	if g := deliveryGoroutines(); g != maxDeliveries {
		t.Errorf("delivery goroutines = %d, want %d", g, maxDeliveries)
	}
	eventually(t, "the others to queue", func() bool {
		ready, _ := queueSizes()
		return ready == n-maxDeliveries
	})
	requireCounts(t, JournalCounts{Waiting: n})
	for i, s := range sessions {
		if !bytes.Equal(readBytes(t, s.cacheFileName), journals[i]) {
			t.Errorf("journal %d changed", i)
		}
	}

	up.down.Store(false)
	close(up.stall)
	requireEachDeliveredOnce(t, got, n)
	for _, s := range sessions {
		requireFinished(t, s)
		requireGone(t, s.cacheFileName)
	}
	if peak := up.peak.Load(); peak > maxDeliveries {
		t.Errorf("connections at once = %d, want at most %d", peak, maxDeliveries)
	}
	requireCounts(t, JournalCounts{})
}

// Journals waiting out a backoff cost no goroutine at all, and are all
// delivered once the upstream returns.
func TestJournalsInBackoffHoldNoWorker(t *testing.T) {
	WaitDeliveries()
	const n = 5 * maxDeliveries
	got := make(chan []*pb.ClientMessage, 2*n)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	cfg.MaxReconnectInterval = time.Hour
	up := &switchedUpstream{}
	up.down.Store(true)
	ctx := withDialer(t.Context(), up.dial)

	completedSessions(ctx, t, cfg, n, nil)
	eventually(t, "every journal to be tried", func() bool {
		ready, delayed := queueSizes()
		return ready == 0 && delayed == n && deliveryGoroutines() == 0
	})

	// Not held up by the others.
	up.down.Store(false)
	sessions, _ := completedSessions(ctx, t, cfg, 1, nil)
	requireFinished(t, sessions[0])
}

func TestQueuedJournalCannotBeResumed(t *testing.T) {
	WaitDeliveries()
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	up := &switchedUpstream{stall: make(chan struct{})}
	up.down.Store(true)
	sessions, _ := completedSessions(withDialer(t.Context(), up.dial), t, cfg, maxDeliveries+1, nil)
	eventually(t, "the pool to fill", func() bool { return up.open.Load() == maxDeliveries })

	for i, s := range sessions { // being delivered, and waiting for a worker
		if r, err := restart(t, cfg.RelayCacheDirectory, sessionUUIDOf(t, s)); r != nil || !errors.Is(err, errJournalInUse) {
			t.Errorf("session %d: restart = %v, %v, want errJournalInUse", i, r, err)
		}
		if s.IsDone() {
			t.Errorf("session %d is done while its journal is queued", i)
		}
	}
}

func TestShutdownDuringOutageLeavesEveryJournal(t *testing.T) {
	cases := map[string]func() *switchedUpstream{
		"dials hang": func() *switchedUpstream { return &switchedUpstream{stall: make(chan struct{})} },
		"dials fail": func() *switchedUpstream { return &switchedUpstream{} },
	}
	for name, outage := range cases {
		t.Run(name, func(t *testing.T) {
			WaitDeliveries()
			resetJournalCounts(t)
			const n = 4 * maxDeliveries
			got := make(chan []*pb.ClientMessage, 2*n)
			cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
			cfg.MaxReconnectInterval = time.Hour
			up := outage()
			up.down.Store(true)
			ctx, shutdown := context.WithCancel(t.Context())
			defer shutdown()
			var done atomic.Int32
			sessions, journals := completedSessions(withDialer(ctx, up.dial), t, cfg, n, func() { done.Add(1) })
			eventually(t, "attempts to be under way", func() bool { return up.dials.Load() >= maxDeliveries })

			shutdown()
			waited := make(chan struct{})
			go func() {
				WaitDeliveries()
				close(waited)
			}()
			select {
			case <-waited:
			case <-time.After(10 * time.Second):
				t.Fatal("WaitDeliveries did not return")
			}

			if g := deliveryGoroutines(); g != 0 {
				t.Errorf("delivery goroutines = %d after WaitDeliveries", g)
			}
			if ready, delayed := queueSizes(); ready != 0 || delayed != 0 {
				t.Errorf("queued after shutdown: %d ready, %d delayed", ready, delayed)
			}
			for i, s := range sessions {
				requireFinished(t, s)
				if !bytes.Equal(readBytes(t, s.cacheFileName), journals[i]) {
					t.Errorf("journal %d changed", i)
				}
				requireUnowned(t, s.cacheFileName)
			}
			if done.Load() != n {
				t.Errorf("onDone ran %d times, want %d", done.Load(), n)
			}
			requireCounts(t, JournalCounts{Waiting: n})

			// The next start delivers each of them once.
			files, err := ScanOrphans(cfg)
			if err != nil {
				t.Fatalf("ScanOrphans: %v", err)
			}
			if err := FlushOrphans(t.Context(), cfg, files); err != nil {
				t.Fatalf("FlushOrphans: %v", err)
			}
			requireEachDeliveredOnce(t, got, n)
			requireCounts(t, JournalCounts{})
		})
	}
}

// Cancelling the context is enough to give the queued journals up, whether or
// not anyone waits for the deliveries.
func TestCancellingDropsQueuedDeliveries(t *testing.T) {
	WaitDeliveries()
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	cfg.MaxReconnectInterval = time.Hour
	up := &switchedUpstream{}
	up.down.Store(true)
	ctx, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	sessions, _ := completedSessions(withDialer(ctx, up.dial), t, cfg, 3, nil)
	eventually(t, "the journals to be delayed", func() bool {
		_, delayed := queueSizes()
		return delayed == len(sessions)
	})
	postponeDelayed(time.Hour) // the first backoff is under a second

	shutdown()

	for _, s := range sessions {
		requireFinished(t, s)
		requireUnowned(t, s.cacheFileName)
	}
}

// Completions, deliveries and the shutdown all at once: each session is either
// delivered or still whole on disk.
func TestShutdownRacingCompletionsLosesNothing(t *testing.T) {
	WaitDeliveries()
	const n = 60
	got := make(chan []*pb.ClientMessage, 2*n)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	ctx, shutdown := context.WithCancel(t.Context())
	defer shutdown()

	var (
		wg  sync.WaitGroup
		all = make(chan *Session, n)
	)
	for i := range n {
		wg.Go(func() {
			s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, nil)
			if err != nil {
				t.Errorf("NewSession: %v", err)
				return
			}
			all <- s
			for _, msg := range []*pb.ClientMessage{ioAccept(), secTtyout("x"), exitMsg()} {
				if _, err := s.HandleClientMessage(msg); err != nil {
					break // refused once cancelled, and so never acknowledged
				}
			}
			_ = s.Close()
		})
		if i == n/2 {
			shutdown()
		}
	}
	wg.Wait()
	close(all)
	WaitDeliveries()
	var sessions []*Session
	for s := range all {
		requireFinished(t, s)
		sessions = append(sessions, s)
	}
	for _, s := range sessions {
		if exists(s.cacheFileName) {
			requireUnowned(t, s.cacheFileName)
		}
	}
	if g := deliveryGoroutines(); g != 0 {
		t.Errorf("delivery goroutines = %d", g)
	}
}

func TestOrphanRecoveryUsesThePoolAndRetries(t *testing.T) {
	WaitDeliveries()
	const n = 3 * maxDeliveries
	got := make(chan []*pb.ClientMessage, 2*n)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	for i := range n {
		writeJournal(t, filepath.Join(cfg.RelayCacheDirectory, uuid.NewV4().String()+".log"),
			ioAccept(), secTtyout(fmt.Sprintf("session-%d", i)), exitMsg())
	}
	up := &switchedUpstream{}
	up.down.Store(true)
	files, err := ScanOrphans(cfg)
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}

	// It returns with the first tries made, while the upstream is still down.
	if err := FlushOrphans(withDialer(t.Context(), up.dial), cfg, files); err == nil {
		t.Error("FlushOrphans reported success with the upstream down")
	}
	if peak := up.peak.Load(); peak > maxDeliveries {
		t.Errorf("connections at once = %d, want at most %d", peak, maxDeliveries)
	}
	// Nothing is delivered twice beside a second recovery.
	if err := FlushOrphans(withDialer(t.Context(), up.dial), cfg, files); err != nil {
		t.Errorf("second FlushOrphans: %v", err)
	}

	up.down.Store(false) // no restart of the daemon
	requireEachDeliveredOnce(t, got, n)
	eventually(t, "the journals to be retired", func() bool {
		left, _ := filepath.Glob(filepath.Join(cfg.RelayCacheDirectory, "*"))
		return len(left) == 0
	})
	if peak := up.peak.Load(); peak > maxDeliveries {
		t.Errorf("connections at once = %d, want at most %d", peak, maxDeliveries)
	}
}

func TestDeliveryStopsAfterReconnectAttempts(t *testing.T) {
	cases := map[string]struct {
		attempts, sessionDials, orphanDials int32
	}{
		// An orphan is tried once whatever reconnect_attempts says.
		"none":  {attempts: 0, sessionDials: 0, orphanDials: 1},
		"one":   {attempts: 1, sessionDials: 1, orphanDials: 1},
		"three": {attempts: 3, sessionDials: 3, orphanDials: 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			WaitDeliveries()
			cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
			cfg.ReconnectAttempts = int(tc.attempts)
			up := &switchedUpstream{}
			up.down.Store(true)
			ctx := withDialer(t.Context(), up.dial)

			sessions, _ := completedSessions(ctx, t, cfg, 1, nil)
			requireFinished(t, sessions[0])
			if got := up.dials.Load(); got != tc.sessionDials {
				t.Errorf("session: %d dials, want %d", got, tc.sessionDials)
			}
			requireUnowned(t, sessions[0].cacheFileName)

			up.dials.Store(0)
			if err := FlushOrphans(ctx, cfg, []string{sessions[0].cacheFileName}); err == nil {
				t.Error("FlushOrphans reported success")
			}
			eventually(t, "the attempts to be used up", func() bool {
				claim, err := claimJournal(sessions[0].cacheFileName, 0)
				if err == nil {
					claim.release()
				}
				return err == nil
			})
			if got := up.dials.Load(); got != tc.orphanDials {
				t.Errorf("orphan: %d dials, want %d", got, tc.orphanDials)
			}
		})
	}
}
