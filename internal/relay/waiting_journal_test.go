// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/waiting_journal_test.go
package relay

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"uuid"
)

// gatedDialer holds every delivery attempt of a session until the test lets it
// go, so that the test can act while the session is waiting for the upstream.
type gatedDialer struct {
	arrived chan struct{} // an attempt is about to connect
	resume  chan error    // nil: connect for real; otherwise fail with it
}

func newGatedDialer() *gatedDialer {
	return &gatedDialer{arrived: make(chan struct{}), resume: make(chan error)}
}

func (g *gatedDialer) dial(ctx context.Context, cfg *config.RelayConfig) (protocol.Processor, error) {
	select {
	case g.arrived <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case err := <-g.resume:
		if err != nil {
			return nil, err
		}
		return connectToUpstream(ctx, cfg)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *gatedDialer) await(t *testing.T) {
	t.Helper()
	select {
	case <-g.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("no delivery attempt")
	}
}

func retryingConfig(dir, upstream string) *config.RelayConfig {
	return &config.RelayConfig{
		RelayCacheDirectory:  dir,
		UpstreamHost:         upstream,
		ConnectTimeout:       time.Second,
		ReconnectAttempts:    -1,
		MaxReconnectInterval: 10 * time.Millisecond,
	}
}

// finishedSession runs a whole I/O session and disconnects the client, leaving
// the session to deliver it.
func finishedSession(ctx context.Context, t *testing.T, cfg *config.RelayConfig) *Session {
	t.Helper()
	s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		s.cancel()
		s.Wait()
	})
	for _, msg := range []*pb.ClientMessage{ioAccept(), secTtyout("output"), exitMsg()} {
		if _, err := s.HandleClientMessage(msg); err != nil {
			t.Fatalf("%T: %v", msg.Type, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return s
}

func requireFinished(t *testing.T, s *Session) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		s.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.cancel()
		t.Fatal("the session is still trying to deliver")
	}
}

// descriptorsUnder counts this process's descriptors on files in dir.
func descriptorsUnder(t *testing.T, dir string) int {
	t.Helper()
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	n := 0
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(target, dir+string(os.PathSeparator)) {
			n++
		}
	}
	return n
}

func TestWaitingJournalsHoldNoDescriptor(t *testing.T) {
	const sessions = 100
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	cfg.MaxReconnectInterval = time.Hour
	var all []*Session
	var tried []chan struct{}
	for range sessions {
		// Each session reports its own first attempt. Counting attempts would
		// not do: on a slow machine the first sessions try again, and are
		// counted twice, before the last one has started.
		first := make(chan struct{})
		var once sync.Once
		ctx := withDialer(t.Context(), func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
			once.Do(func() { close(first) })
			return nil, errors.New("upstream is down")
		})
		tried = append(tried, first)
		all = append(all, finishedSession(ctx, t, cfg))
	}
	for _, first := range tried {
		select {
		case <-first:
		case <-time.After(30 * time.Second):
			t.Fatal("a session never tried to deliver")
		}
	}
	// A session that has not tried again may still be about to; none of them
	// can hold its journal by then.
	if n := descriptorsUnder(t, cfg.RelayCacheDirectory); n > 0 {
		t.Errorf("%d waiting sessions hold %d descriptors", len(all), n)
	}
}

// An attempt that fails after it reached the upstream gives the journal up too.
func TestFailedDeliveryAttemptReleasesTheJournal(t *testing.T) {
	upstream := startAckServer(t, func(protocol.Processor) {}) // closes at once
	cfg := retryingConfig(t.TempDir(), upstream)
	g := newGatedDialer()
	finishedSession(withDialer(t.Context(), g.dial), t, cfg)

	g.await(t)
	g.resume <- nil
	g.await(t) // the first attempt is over
	if n := descriptorsUnder(t, cfg.RelayCacheDirectory); n != 0 {
		t.Errorf("%d descriptors held after a failed attempt", n)
	}
}

func TestWaitingJournalStaysOwnedInThisDaemon(t *testing.T) {
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	g := newGatedDialer()
	s := finishedSession(withDialer(t.Context(), g.dial), t, cfg)
	g.await(t)
	if n := descriptorsUnder(t, cfg.RelayCacheDirectory); n != 0 {
		t.Fatalf("the journal is not waiting unlocked: %d descriptors", n)
	}
	before := readBytes(t, s.cacheFileName)

	if got, err := restart(t, cfg.RelayCacheDirectory, sessionUUIDOf(t, s)); got != nil || !errors.Is(err, errJournalInUse) {
		t.Errorf("restart = %v, %v, want errJournalInUse", got, err)
	}
	if c, err := claimJournal(s.cacheFileName, 0); !errors.Is(err, errJournalInUse) {
		t.Errorf("second claim = %v, %v, want errJournalInUse", c, err)
	}
	// Recovery skips it without connecting: a dial would block on the gate.
	if err := FlushOrphanedFile(withDialer(t.Context(), g.dial), s.cacheFileName, cfg); err != nil {
		t.Errorf("FlushOrphanedFile: %v", err)
	}
	if _, err := ScanOrphans(cfg); err != nil {
		t.Errorf("ScanOrphans: %v", err)
	}
	if !bytes.Equal(before, readBytes(t, s.cacheFileName)) {
		t.Errorf("the waiting journal changed")
	}
}

// While an attempt is under way, another daemon cannot take the journal.
func TestDeliveryAttemptHoldsTheJournalLock(t *testing.T) {
	sending := make(chan struct{}, 1)
	upstream := startAckServer(t, func(proc protocol.Processor) {
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		select {
		case sending <- struct{}{}:
		default:
		}
		drain(proc) // no acknowledgement, so the attempt stays under way
	})
	cfg := retryingConfig(t.TempDir(), upstream)
	s := finishedSession(t.Context(), t, cfg)
	select {
	case <-sending:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was sent")
	}

	f, err := os.Open(s.cacheFileName)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("flock of a journal being delivered = %v, want EWOULDBLOCK", err)
	}
}

// Another daemon sharing the cache directory has the journal, in each of the
// states its own delivery attempt puts it in, when ours comes due. Ours must
// send nothing, and deliver once the other one has given up.
func TestDeliveryWaitsForAnotherProcess(t *testing.T) {
	cases := map[string]func(t *testing.T, path string) (giveUp func()){
		"locked": func(t *testing.T, path string) func() {
			return lockAsAnotherProcess(t, path)
		},
		"being flushed": func(t *testing.T, path string) func() {
			unlock := lockAsAnotherProcess(t, path)
			if err := os.Rename(path, path+FlushingSuffix); err != nil {
				t.Fatalf("rename: %v", err)
			}
			return func() {
				if err := os.Rename(path+FlushingSuffix, path); err != nil {
					t.Fatalf("rename back: %v", err)
				}
				unlock()
			}
		},
	}
	for name, take := range cases {
		t.Run(name, func(t *testing.T) {
			upstream, received := committingUpstream(t)
			cfg := retryingConfig(t.TempDir(), upstream)
			g := newGatedDialer()
			s := finishedSession(withDialer(t.Context(), g.dial), t, cfg)
			g.await(t)
			want := readBytes(t, s.cacheFileName)
			giveUp := take(t, s.cacheFileName)

			g.resume <- nil
			g.await(t) // that attempt is over, and the session is not
			giveUp()
			g.resume <- nil
			requireFinished(t, s)
			if got := received(); !bytes.Equal(got, want) {
				t.Errorf("upstream received %d bytes, want the %d of the journal", len(got), len(want))
			}
			requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix)
		})
	}
}

// Another daemon dealt with the journal while the session waited: the session
// must end without sending or touching anything.
func TestDeliveryStopsWhenAnotherProcessTookTheJournal(t *testing.T) {
	rename := func(suffix string) func(string) error {
		return func(p string) error { return os.Rename(p, p+suffix) }
	}
	cases := map[string]struct {
		change func(path string) error
		left   string // suffix of the file that must still hold the journal
		gone   bool   // the journal itself was removed
	}{
		"delivered and removed": {change: os.Remove, gone: true},
		"delivered and renamed": {change: rename(DeliveredSuffix), left: DeliveredSuffix},
		"rejected":              {change: rename(RejectedSuffix), left: RejectedSuffix},
		"incomplete":            {change: rename(IncompleteSuffix), left: IncompleteSuffix},
		"replaced": {change: func(p string) error {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.Rename(p, p+DeliveredSuffix); err != nil {
				return err
			}
			return os.WriteFile(p, data, 0o600)
		}, left: ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var sent atomic.Int64
			upstream := startAckServer(t, func(proc protocol.Processor) {
				for {
					if _, err := proc.ReadClientMessage(); err != nil {
						return
					}
					sent.Add(1)
				}
			})
			cfg := retryingConfig(t.TempDir(), upstream)
			g := newGatedDialer()
			s := finishedSession(withDialer(t.Context(), g.dial), t, cfg)
			g.await(t)
			want := readBytes(t, s.cacheFileName)
			if err := tc.change(s.cacheFileName); err != nil {
				t.Fatalf("change: %v", err)
			}

			g.resume <- nil
			requireFinished(t, s)
			if n := sent.Load(); n != 0 {
				t.Errorf("sent %d records of a journal that was taken", n)
			}
			if tc.gone {
				requireGone(t, s.cacheFileName)
			} else if !bytes.Equal(want, readBytes(t, s.cacheFileName+tc.left)) {
				t.Errorf("the journal changed")
			}
			requireUnowned(t, s.cacheFileName)
		})
	}
}

// The name can be moved between opening a journal and locking it.
func TestLockRefusesAFileThePathNoLongerNames(t *testing.T) {
	j := newParkedJournal(t, ioAccept())
	f, err := os.Open(j.path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()
	if err := os.Rename(j.path, j.path+DeliveredSuffix); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := lockOpenJournal(f, j.path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("lockOpenJournal = %v, want fs.ErrNotExist", err)
	}
}
