// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync/atomic"
	"testing"
	"uuid"
)

// panicProcessor is an upstream connection that panics on the first message
// holding marker, and otherwise behaves like the connection it wraps.
type panicProcessor struct {
	protocol.Processor // nil when every message panics
	marker             string
	closed             *atomic.Int32
}

func (p panicProcessor) WriteClientMessageContext(ctx context.Context, msg *pb.ClientMessage) error {
	if p.marker == "" || string(msg.GetTtyoutBuf().GetData()) == p.marker {
		panic("injected: replay to upstream")
	}
	return p.Processor.WriteClientMessageContext(ctx, msg)
}

func (p panicProcessor) Unwrap() protocol.Processor { return p.Processor }

func (p panicProcessor) Close() error {
	p.closed.Add(1)
	if p.Processor == nil {
		return nil
	}
	return p.Processor.Close()
}

func withDialer(ctx context.Context, dial dialFunc) context.Context {
	return context.WithValue(ctx, dialerKey{}, dial)
}

// recoveryUpstream is a working upstream and the relay config that reaches it.
func recoveryUpstream(t *testing.T, dir string) *config.RelayConfig {
	t.Helper()
	upstream, err := newMockUpstreamServer(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock upstream: %v", err)
	}
	t.Cleanup(upstream.Close)
	cfg := durabilityConfig(upstream.Addr())
	cfg.RelayCacheDirectory = dir
	return cfg
}

func requirePanicsSince(t *testing.T, before, want int64) {
	t.Helper()
	if got := metrics.Global.GetBackgroundPanics() - before; got != want {
		t.Errorf("background panics counted = %d, want %d", got, want)
	}
}

// A panic anywhere in a session's flush must cost that one delivery attempt and
// nothing else: the process lives, the journal is untouched and free, and the
// session ends the way every session ends.
func TestPanicInSessionFlushLeavesJournalForRecovery(t *testing.T) {
	var closed atomic.Int32
	dialers := map[string]struct {
		dial       dialFunc
		wantClosed int32
	}{
		"while connecting": {dial: func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
			panic("injected: connect to upstream")
		}},
		"while replaying": {wantClosed: 1, dial: func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
			return panicProcessor{closed: &closed}, nil
		}},
	}
	starts := map[string]func(*testing.T, context.Context, *config.RelayConfig, func()) *Session{
		"new session": func(t *testing.T, ctx context.Context, cfg *config.RelayConfig, onDone func()) *Session {
			s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, onDone)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := s.HandleClientMessage(ioAccept()); err != nil {
				t.Fatalf("accept replay: %v", err)
			}
			return s
		},
		"restarted session": func(t *testing.T, ctx context.Context, cfg *config.RelayConfig, onDone func()) *Session {
			id := uuid.NewV4()
			writeJournal(t, filepath.Join(cfg.RelayCacheDirectory, id.String()+".log"), ioAccept())
			s, err := NewRestartSession(ctx, restartAt(id, &pb.TimeSpec{}), cfg, onDone)
			if err != nil {
				t.Fatalf("NewRestartSession: %v", err)
			}
			return s
		},
	}

	for dialName, d := range dialers {
		for startName, start := range starts {
			t.Run(startName+" "+dialName, func(t *testing.T) {
				closed.Store(0)
				cfg := &config.RelayConfig{RelayCacheDirectory: t.TempDir(), ReconnectAttempts: -1}
				var done atomic.Int32
				before := metrics.Global.GetBackgroundPanics()

				s := start(t, withDialer(t.Context(), d.dial), cfg, func() { done.Add(1) })
				for _, msg := range []*pb.ClientMessage{secTtyout("kept"), exitMsg()} {
					if _, err := s.HandleClientMessage(msg); err != nil {
						t.Fatalf("handle: %v", err)
					}
				}
				journal := readBytes(t, s.cacheFileName)
				finish(t, s)

				if got := readBytes(t, s.cacheFileName); !bytes.Equal(got, journal) {
					t.Errorf("journal changed: %d bytes, want the %d written", len(got), len(journal))
				}
				requireUnowned(t, s.cacheFileName)
				if got := done.Load(); got != 1 {
					t.Errorf("onDone called %d times, want 1", got)
				}
				if !s.IsDone() {
					t.Error("IsDone() = false after the runner ended")
				}
				if got := closed.Load(); got != d.wantClosed {
					t.Errorf("upstream connection closed %d times, want %d", got, d.wantClosed)
				}
				requirePanicsSince(t, before, 1)

				healthy := recoveryUpstream(t, cfg.RelayCacheDirectory)
				if err := RecoverOrphans(t.Context(), healthy); err != nil {
					t.Fatalf("RecoverOrphans: %v", err)
				}
				requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix)
			})
		}
	}
}

// The runner also seals the journal when the write phase ends. A panic there
// must stop the session for good before the journal is given up, or a later
// owner would share it with a writer that still accepts messages.
func TestPanicWhileSealingJournalEndsSession(t *testing.T) {
	for name, panics := range map[string]int32{"once": 1, "again in recovery": 2} {
		t.Run(name, func(t *testing.T) {
			var done atomic.Int32
			var s *Session
			var lateErr error
			// onDone runs after the journal is given up and before the
			// session context is cancelled: the moment a new owner could
			// appear beside a session that still takes messages.
			onDone := func() {
				done.Add(1)
				_, lateErr = s.HandleClientMessage(secTtyout("late"))
			}
			s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(),
				noFlushConfig(t.TempDir()), onDone)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			journal := readBytes(t, s.cacheFileName)
			before := metrics.Global.GetBackgroundPanics()
			var left atomic.Int32
			left.Store(panics)
			wrapJournal(s, func(real journalFile) journalFile {
				return panicSync{journalFile: real, left: &left}
			})

			s.endWrite()
			waitRelaySession(t, s, secWait)

			if lateErr == nil {
				t.Error("message accepted after the runner panicked")
			}
			if err := s.Close(); err != nil {
				t.Logf("close after panic: %v", err)
			}
			if got := readBytes(t, s.cacheFileName); !bytes.Equal(got, journal) {
				t.Errorf("journal changed: %d bytes, want %d", len(got), len(journal))
			}
			requireUnowned(t, s.cacheFileName)
			if got := done.Load(); got != 1 {
				t.Errorf("onDone called %d times, want 1", got)
			}
			requirePanicsSince(t, before, int64(panics))
		})
	}
}

// panicSync panics on its first left calls to Sync.
type panicSync struct {
	journalFile
	left *atomic.Int32
}

func (p panicSync) Sync() error {
	if p.left.Add(-1) >= 0 {
		panic("injected: fsync")
	}
	return p.journalFile.Sync()
}

func TestPanicInOnDoneIsContained(t *testing.T) {
	before := metrics.Global.GetBackgroundPanics()
	var done atomic.Int32
	s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(),
		noFlushConfig(t.TempDir()), func() {
			done.Add(1)
			panic("injected: onDone")
		})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	finish(t, s)

	if got := done.Load(); got != 1 {
		t.Errorf("onDone called %d times, want 1", got)
	}
	requireUnowned(t, s.cacheFileName)
	requirePanicsSince(t, before, 1)
}

// One journal that panics the flusher must not cost the others their delivery,
// however many there are of it.
func TestPanicInOrphanFlushSparesOtherJournals(t *testing.T) {
	const marker = "poison"
	dir := t.TempDir()
	cfg := recoveryUpstream(t, dir)
	var closed atomic.Int32
	ctx := withDialer(t.Context(), func(ctx context.Context, cfg *config.RelayConfig) (protocol.Processor, error) {
		proc, err := connectToUpstream(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return panicProcessor{Processor: proc, marker: marker, closed: &closed}, nil
	})

	journal := func(data string) string {
		path := filepath.Join(dir, uuid.NewV4().String()+".log")
		writeJournal(t, path, ioAccept(), secTtyout(data), exitMsg())
		return path
	}
	// More poisoned journals than there are flush workers, ahead of the good one.
	var files []string
	for range 7 {
		files = append(files, journal(marker))
	}
	healthy := journal("fine")
	files = append(files, healthy)
	want := readBytes(t, files[0])
	before := metrics.Global.GetBackgroundPanics()

	err := FlushOrphans(ctx, cfg, files)
	if err == nil || !strings.Contains(err.Error(), "panic while flushing") {
		t.Fatalf("FlushOrphans = %v, want the panics reported", err)
	}

	requireGone(t, healthy, healthy+FlushingSuffix)
	requirePanicsSince(t, before, 7)
	if got := closed.Load(); got != 8 {
		t.Errorf("upstream connections closed = %d, want 8", got)
	}
	for _, path := range files[:7] {
		requireUnowned(t, path+FlushingSuffix)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat %s = %v, want it under the flushing name", path, err)
		}
		if got := readBytes(t, path+FlushingSuffix); !bytes.Equal(got, want) {
			t.Errorf("%s changed", path)
		}
	}
	// The next start picks them all up again.
	found, err := ScanOrphans(cfg)
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if len(found) != 7 {
		t.Errorf("next scan found %d journals, want 7", len(found))
	}
}
