// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
	"testing"
	"time"
	"uuid"
)

// resetJournalCounts forgets the journals earlier tests left behind.
func resetJournalCounts(t *testing.T) {
	t.Helper()
	inventory.Lock()
	defer inventory.Unlock()
	clear(inventory.state)
	clear(inventory.counts)
	publishLocked()
}

// requireCounts checks the counts both as the management API reads them and as
// the metrics report them.
func requireCounts(t *testing.T, want JournalCounts) {
	t.Helper()
	// The gauges first: they have to be right without anything being asked.
	gauges := JournalCounts{
		Waiting:    metrics.Global.GetRelayJournalsWaiting(),
		Rejected:   metrics.Global.GetRelayJournalsRejected(),
		Incomplete: metrics.Global.GetRelayJournalsIncomplete(),
		Failed:     metrics.Global.GetRelayJournalsFailed(),
		Cut:        want.Cut, // it has no gauge
	}
	if gauges != want {
		t.Errorf("journal gauges = %+v, want %+v", gauges, want)
	}
	if got := CurrentJournalCounts(); got != want {
		t.Errorf("journal counts = %+v, want %+v", got, want)
	}
}

type logRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

type logRecorder struct {
	mu      sync.Mutex
	records []logRecord
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *logRecorder) WithGroup(string) slog.Handler            { return r }

func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	entry := logRecord{level: rec.Level, message: rec.Message, attrs: map[string]string{}}
	rec.Attrs(func(a slog.Attr) bool {
		entry.attrs[a.Key] = a.Value.String()
		return true
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, entry)
	return nil
}

// find returns the records whose message contains text.
func (r *logRecorder) find(text string) []logRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []logRecord
	for _, rec := range r.records {
		if strings.Contains(rec.message, text) {
			found = append(found, rec)
		}
	}
	return found
}

func recordLogs(t *testing.T) *logRecorder {
	t.Helper()
	r := &logRecorder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(r))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return r
}

// requireParkedWarning checks for the one WARN that names a parked journal and
// says why it was parked.
func requireParkedWarning(t *testing.T, logs *logRecorder, path, reason string) {
	t.Helper()
	found := logs.find("journal parked")
	if len(found) != 1 {
		t.Fatalf("parking warnings = %v, want one", found)
	}
	got := found[0]
	if got.level != slog.LevelWarn || got.attrs["path"] != path || !strings.Contains(got.attrs["reason"], reason) {
		t.Errorf("parking record = %+v, want WARN for %s with a reason naming %q", got, path, reason)
	}
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond) // polling: the delivery has no handle to wait on
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// storingUpstream acknowledges a whole session as sudo_logsrvd does and hands
// the records of each connection to got once the peer is gone. A session
// without an ExitMessage gets its log_id and a commit point for each I/O record.
func storingUpstream(t *testing.T, got chan<- []*pb.ClientMessage) string {
	t.Helper()
	return startExchangeUpstream(t, nil, func(proc protocol.Processor, conn net.Conn) {
		var records []*pb.ClientMessage
		var elapsed time.Duration
		defer func() { got <- records }()
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			records = append(records, msg)
			if err := ackIO(proc, msg, &elapsed); err != nil {
				return
			}
			var reply *pb.ServerMessage
			switch {
			case msg.GetAcceptMsg().GetExpectIobufs():
				reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}}
			case msg.GetExitMsg() != nil:
				reply = commitPointMsg(time.Hour)
			default:
				continue
			}
			if err := proc.WriteServerMessage(reply); err != nil {
				return
			}
		}
	})
}

func receive(t *testing.T, got <-chan []*pb.ClientMessage) []*pb.ClientMessage {
	t.Helper()
	select {
	case records := <-got:
		return records
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the upstream")
		return nil
	}
}

func withGrace(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, graceKey{}, d)
}

// pendingGraceOf returns the running grace period of a journal, or nil.
func pendingGraceOf(path string) *pendingGrace {
	graces.Lock()
	defer graces.Unlock()
	return graces.byJournal[journalKey(path)]
}

// abandonedSession runs a session whose client disconnects without an
// ExitMessage.
func abandonedSession(ctx context.Context, t *testing.T, cfg *config.RelayConfig, accept *pb.ClientMessage) *Session {
	t.Helper()
	s, err := NewSession(ctx, uuid.NewV4(), accept.GetAcceptMsg(), cfg, nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if accept.GetAcceptMsg().GetExpectIobufs() {
		for _, msg := range []*pb.ClientMessage{accept, secTtyout("output")} {
			if _, err := s.HandleClientMessage(msg); err != nil {
				t.Fatalf("%T: %v", msg.Type, err)
			}
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s.Wait()
	return s
}

func TestJournalIsCountedAsWaitingUntilDelivered(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	g := newGatedDialer()
	s := finishedSession(withDialer(t.Context(), g.dial), t, cfg)

	g.await(t)
	requireCounts(t, JournalCounts{Waiting: 1})
	g.resume <- errors.New("upstream is down")
	g.await(t)
	requireCounts(t, JournalCounts{Waiting: 1})
	g.resume <- nil
	requireFinished(t, s)

	receive(t, got)
	requireGone(t, s.cacheFileName)
	requireCounts(t, JournalCounts{})
}

func TestLiveSessionIsNotCounted(t *testing.T) {
	resetJournalCounts(t)
	s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(), retryingConfig(t.TempDir(), "127.0.0.1:1"), nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	requireCounts(t, JournalCounts{})
	s.cancel()
	s.Wait()
}

func TestRefusedJournalIsCountedAndReported(t *testing.T) {
	resetJournalCounts(t)
	logs := recordLogs(t)
	addr := startExchangeUpstream(t, nil, refuseAtOnce(errorReply("no thanks")))
	s := finishedSession(t.Context(), t, retryingConfig(t.TempDir(), addr))
	requireFinished(t, s)

	parked := s.cacheFileName + RejectedSuffix
	requireCounts(t, JournalCounts{Rejected: 1})
	requireParkedWarning(t, logs, parked, "no thanks")

	// An operator who deals with the file sees the count go down.
	if err := os.Remove(parked); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := CurrentJournalCounts(); got != (JournalCounts{}) {
		t.Errorf("journal counts = %+v after the file was removed", got)
	}
	requireCounts(t, JournalCounts{})
}

func TestFailedJournalIsCountedAndReported(t *testing.T) {
	resetJournalCounts(t)
	logs := recordLogs(t)
	s := interruptedSession(t)
	injectFaults(s, &faultyFile{syncErr: syscall.EIO})
	if _, err := s.HandleClientMessage(secTtyout("lost")); err == nil {
		t.Fatal("a failing fsync was not reported")
	}
	requireCounts(t, JournalCounts{Failed: 1})
	requireParkedWarning(t, logs, s.cacheFileName+FailedSuffix, "input/output error")

	if err := s.Close(); err != nil {
		t.Logf("Close: %v", err)
	}
	s.Wait()
	// Parked, so it is neither waiting nor given a grace period.
	requireCounts(t, JournalCounts{Failed: 1})
	if pendingGraceOf(s.cacheFileName) != nil {
		t.Error("a failed journal is waiting for a restart")
	}
}

func TestAbandonedSessionIsDeliveredAfterGracePeriod(t *testing.T) {
	cases := map[string]struct {
		accept  *pb.ClientMessage
		records int
		parked  bool
	}{
		"I/O session is sent and parked":         {accept: ioAccept(), records: 2, parked: true},
		"event-only session is sent and retired": {accept: eventOnlyAccept(), records: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resetJournalCounts(t)
			logs := recordLogs(t)
			got := make(chan []*pb.ClientMessage, 2)
			cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
			cfg.ResponseTimeout = 200 * time.Millisecond

			s := abandonedSession(withGrace(t.Context(), 10*time.Millisecond), t, cfg, tc.accept)

			if records := receive(t, got); len(records) != tc.records {
				t.Errorf("upstream got %d records, want %d", len(records), tc.records)
			}
			parked := s.cacheFileName + IncompleteSuffix
			want := JournalCounts{}
			if tc.parked {
				want.Incomplete = 1
				eventually(t, "the journal to be parked", func() bool { return exists(parked) })
			}
			eventually(t, "the journal to leave the queue", func() bool { return CurrentJournalCounts() == want })
			requireCounts(t, want)
			requireGone(t, s.cacheFileName)
			if tc.parked {
				requireParkedWarning(t, logs, parked, "no ExitMessage")
			}
		})
	}
}

func TestAbandonedSessionIsRetriedUntilTheUpstreamReturns(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	g := newGatedDialer()
	ctx := withGrace(withDialer(t.Context(), g.dial), 10*time.Millisecond)
	s := abandonedSession(ctx, t, cfg, eventOnlyAccept())

	for range 3 {
		g.await(t)
		g.resume <- errors.New("upstream is down")
	}
	g.await(t)
	requireCounts(t, JournalCounts{Waiting: 1})
	// Owned while it is being delivered.
	if got, err := restart(t, cfg.RelayCacheDirectory, sessionUUIDOf(t, s)); got != nil || !errors.Is(err, errJournalInUse) {
		t.Errorf("restart = %v, %v, want errJournalInUse", got, err)
	}
	g.resume <- nil

	receive(t, got)
	eventually(t, "the journal to be retired", func() bool { return !exists(s.cacheFileName) })
	eventually(t, "the count to drop", func() bool { return CurrentJournalCounts() == JournalCounts{} })
}

func TestRestartWithinGracePeriodResumesTheSession(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	const grace = 500 * time.Millisecond
	ctx := withGrace(t.Context(), grace)
	first := abandonedSession(ctx, t, cfg, ioAccept())
	requireCounts(t, JournalCounts{Waiting: 1})

	s, err := NewRestartSession(ctx, restartAt(sessionUUIDOf(t, first), &pb.TimeSpec{}), cfg, nil)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	if pendingGraceOf(s.cacheFileName) != nil {
		t.Error("the grace period outlived the restart")
	}
	requireCounts(t, JournalCounts{})

	// Closing the first session again must not start a new grace period.
	if err := first.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if pendingGraceOf(s.cacheFileName) != nil {
		t.Error("a second Close of the old session started a grace period")
	}
	requireCounts(t, JournalCounts{})

	// Nothing is delivered while the resumed session is live, however long.
	select {
	case records := <-got:
		t.Fatalf("delivered %d records of a resumed session", len(records))
	case <-time.After(2 * grace):
	}
	for _, msg := range []*pb.ClientMessage{secTtyout("more"), exitMsg()} {
		if _, err := s.HandleClientMessage(msg); err != nil {
			t.Fatalf("%T: %v", msg.Type, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireFinished(t, s)
	if records := receive(t, got); len(records) != 4 {
		t.Errorf("upstream got %d records, want the whole session of 4", len(records))
	}
	requireCounts(t, JournalCounts{})
}

func TestAResumedSessionThatIsAbandonedAgainGetsANewGracePeriod(t *testing.T) {
	resetJournalCounts(t)
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	ctx := withGrace(t.Context(), time.Hour)
	first := abandonedSession(ctx, t, cfg, ioAccept())
	old := pendingGraceOf(first.cacheFileName)

	s, err := NewRestartSession(ctx, restartAt(sessionUUIDOf(t, first), &pb.TimeSpec{}), cfg, nil)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s.Wait()
	if again := pendingGraceOf(s.cacheFileName); again == nil || again == old {
		t.Errorf("grace period = %p after %p, want a new one", again, old)
	}
	// The one that was replaced delivers nothing if its timer was already
	// firing.
	if endGrace(journalKey(s.cacheFileName), old) {
		t.Error("a replaced grace period is still in force")
	}
	requireCounts(t, JournalCounts{Waiting: 1})
}

func TestARefusedRestartLeavesTheGracePeriodRunning(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	cfg.ResponseTimeout = 200 * time.Millisecond
	ctx := withGrace(t.Context(), 200*time.Millisecond)
	s := abandonedSession(ctx, t, cfg, ioAccept())

	beyond := &pb.TimeSpec{TvSec: 1000}
	if got, err := NewRestartSession(ctx, restartAt(sessionUUIDOf(t, s), beyond), cfg, nil); err == nil {
		t.Fatalf("restart beyond the journal = %v, want it refused", got)
	}
	receive(t, got)
	eventually(t, "the journal to be parked", func() bool { return exists(s.cacheFileName + IncompleteSuffix) })
}

func TestGracePeriodThatEndsWhileTheJournalIsOwnedIsTriedAgain(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	ctx := withGrace(t.Context(), 20*time.Millisecond)

	path := filepath.Join(cfg.RelayCacheDirectory, uuid.NewV4().String()+".log")
	writeJournal(t, path, eventOnlyAccept())
	claim, err := claimJournal(path, 0)
	if err != nil {
		t.Fatalf("claimJournal: %v", err)
	}
	awaitRestart(ctx, cfg, "id", path)
	first := pendingGraceOf(path)
	eventually(t, "a second grace period", func() bool {
		g := pendingGraceOf(path)
		return g != nil && g != first
	})
	claim.release()

	receive(t, got)
	eventually(t, "the journal to be retired", func() bool { return !exists(path) })
}

func TestAbandonedSessionCannotBeResumedOnceDelivered(t *testing.T) {
	resetJournalCounts(t)
	got := make(chan []*pb.ClientMessage, 2)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	cfg.ResponseTimeout = 200 * time.Millisecond
	s := abandonedSession(withGrace(t.Context(), 10*time.Millisecond), t, cfg, ioAccept())
	receive(t, got)
	eventually(t, "the journal to be parked", func() bool { return exists(s.cacheFileName + IncompleteSuffix) })
	eventually(t, "the journal to be released", func() bool {
		claim, err := claimJournal(s.cacheFileName, 0)
		if err == nil {
			claim.release()
		}
		return !errors.Is(err, errJournalInUse)
	})

	if r, err := restart(t, cfg.RelayCacheDirectory, sessionUUIDOf(t, s)); r != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("restart = %v, %v, want no journal", r, err)
	}
}

// Restarts race the end of the grace period. Whichever wins, each session
// reaches the upstream exactly once.
func TestRestartRacingTheEndOfTheGracePeriod(t *testing.T) {
	resetJournalCounts(t)
	const sessions = 30
	got := make(chan []*pb.ClientMessage, 4*sessions)
	cfg := retryingConfig(t.TempDir(), storingUpstream(t, got))
	cfg.ResponseTimeout = 200 * time.Millisecond
	ctx := withGrace(t.Context(), time.Millisecond)

	var (
		wg      sync.WaitGroup
		resumed = make(chan *Session, sessions)
	)
	for range sessions {
		s := abandonedSession(ctx, t, cfg, ioAccept())
		id := sessionUUIDOf(t, s)
		wg.Go(func() {
			r, err := NewRestartSession(ctx, restartAt(id, &pb.TimeSpec{}), cfg, nil)
			if err != nil {
				return // the delivery had it
			}
			if _, err := r.HandleClientMessage(exitMsg()); err != nil {
				t.Errorf("exit: %v", err)
			}
			if err := r.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			resumed <- r
		})
	}
	wg.Wait()
	close(resumed)
	for r := range resumed {
		requireFinished(t, r)
	}

	for range sessions {
		receive(t, got)
	}
	eventually(t, "the queue to empty", func() bool { return CurrentJournalCounts().Waiting == 0 })
	select {
	case records := <-got:
		t.Errorf("a session reached the upstream twice: %v", records)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestJournalThatFailsAtCloseGetsNoGracePeriod(t *testing.T) {
	resetJournalCounts(t)
	s := newJournalSession(t)
	injectFaults(s, &faultyFile{syncErr: syscall.EIO})
	if err := s.Close(); err == nil {
		t.Fatal("a failing fsync was not reported")
	}
	s.Wait()
	requireCounts(t, JournalCounts{Failed: 1})
	if pendingGraceOf(s.cacheFileName) != nil {
		t.Error("a failed journal is waiting for a restart")
	}
}

// With the attempts used up the journal stays for the next start: still
// counted, and no longer owned.
func TestJournalLeftAfterTheLastAttemptStaysCounted(t *testing.T) {
	resetJournalCounts(t)
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	cfg.ReconnectAttempts = 1
	s := finishedSession(t.Context(), t, cfg)
	requireFinished(t, s)
	requireCounts(t, JournalCounts{Waiting: 1})
	requireUnowned(t, s.cacheFileName)
}

func TestOrphanRecoveryUpdatesTheCounts(t *testing.T) {
	cases := map[string]struct {
		reply exchange
		want  JournalCounts
	}{
		"delivered": {reply: takeAndClose, want: JournalCounts{}},
		"refused":   {reply: refuseAtOnce(errorReply("no")), want: JournalCounts{Rejected: 1}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resetJournalCounts(t)
			cfg := retryingConfig(t.TempDir(), startExchangeUpstream(t, nil, tc.reply))
			writeJournal(t, filepath.Join(cfg.RelayCacheDirectory, uuid.NewV4().String()+".log"), eventOnlyAccept())
			files, err := ScanOrphans(cfg)
			if err != nil {
				t.Fatalf("ScanOrphans: %v", err)
			}
			requireCounts(t, JournalCounts{Waiting: 1})
			if err := FlushOrphans(t.Context(), cfg, files); (err != nil) != (tc.want.Rejected > 0) {
				t.Errorf("FlushOrphans: %v", err)
			}
			requireCounts(t, tc.want)
		})
	}
}

func TestShutdownDuringGracePeriodLeavesTheJournal(t *testing.T) {
	resetJournalCounts(t)
	cfg := retryingConfig(t.TempDir(), "127.0.0.1:1")
	ctx, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	dialed := make(chan struct{}, 1)
	ctx = withDialer(ctx, func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
		dialed <- struct{}{}
		return nil, errors.New("must not be dialled")
	})
	s := abandonedSession(withGrace(ctx, 200*time.Millisecond), t, cfg, ioAccept())
	before := readBytes(t, s.cacheFileName)
	shutdown()

	eventually(t, "the grace period to be dropped", func() bool { return pendingGraceOf(s.cacheFileName) == nil })
	select {
	case <-dialed:
		t.Error("delivery started after shutdown")
	case <-time.After(400 * time.Millisecond): // past the grace period
	}
	if after := readBytes(t, s.cacheFileName); !slices.Equal(before, after) {
		t.Errorf("the journal changed: %q, want %q", after, before)
	}
	requireUnowned(t, s.cacheFileName)
}

func TestStartupCountsTheJournalsInTheCache(t *testing.T) {
	resetJournalCounts(t)
	logs := recordLogs(t)
	dir := t.TempDir()
	for _, name := range []string{
		"a.log", "b.log.flushing",
		"c.log" + RejectedSuffix, "d.log" + RejectedSuffix,
		"e.log" + IncompleteSuffix, "f.log" + FailedSuffix,
		// Neither waiting nor parked; the second is counted as a cut copy.
		"g.log" + DeliveredSuffix, "h.log.cut1", "notes.rejected",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	cfg := &config.RelayConfig{RelayCacheDirectory: dir}

	for range 2 { // a second scan counts nothing twice
		if _, err := ScanOrphans(cfg); err != nil {
			t.Fatalf("ScanOrphans: %v", err)
		}
		requireCounts(t, JournalCounts{Waiting: 2, Rejected: 2, Incomplete: 1, Failed: 1, Cut: 1})
	}

	found := logs.find("parked journals")
	if len(found) != 2 {
		t.Fatalf("startup warnings = %v, want one per scan", found)
	}
	want := map[string]string{"directory": dir, "waiting": "2", "rejected": "2", "incomplete": "1", "failed": "1", "cut": "1"}
	for key, value := range want {
		if found[0].attrs[key] != value {
			t.Errorf("startup warning %s = %q, want %q", key, found[0].attrs[key], value)
		}
	}
	if found[0].level != slog.LevelWarn {
		t.Errorf("startup level = %v, want WARN", found[0].level)
	}
}

func TestStartupWithNothingParkedDoesNotWarn(t *testing.T) {
	resetJournalCounts(t)
	logs := recordLogs(t)
	if _, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: t.TempDir()}); err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	found := logs.find("Relay journals at startup")
	if len(found) != 1 || found[0].level != slog.LevelInfo {
		t.Errorf("startup records = %+v, want one at INFO", found)
	}
}

func TestGracePeriodFollowsReconnectInterval(t *testing.T) {
	cases := []struct {
		interval, want time.Duration
	}{
		{0, time.Minute},
		{-time.Second, time.Minute},
		{time.Second, time.Minute},
		{time.Minute, 5 * time.Minute},
		{2 * time.Minute, 10 * time.Minute},
		{math.MaxInt64, math.MaxInt64 / 5 * 5},
	}
	for _, tc := range cases {
		got := restartGrace(t.Context(), &config.RelayConfig{MaxReconnectInterval: tc.interval})
		if got != tc.want {
			t.Errorf("restartGrace(%v) = %v, want %v", tc.interval, got, tc.want)
		}
	}
}
