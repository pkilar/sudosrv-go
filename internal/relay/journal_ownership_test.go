// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"uuid"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// writeJournal writes msgs to path in journal framing.
func writeJournal(t *testing.T, path string, msgs ...*pb.ClientMessage) {
	t.Helper()
	var b bytes.Buffer
	for _, msg := range msgs {
		if err := writeProtoMessage(&b, msg); err != nil {
			t.Fatalf("frame: %v", err)
		}
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
}

// parkedJournal is an abandoned journal that nothing owns.
type parkedJournal struct {
	dir, path string
	id        uuid.UUID
}

func newParkedJournal(t *testing.T, msgs ...*pb.ClientMessage) parkedJournal {
	t.Helper()
	j := parkedJournal{dir: t.TempDir(), id: uuid.NewV4()}
	j.path = filepath.Join(j.dir, j.id.String()+".log")
	writeJournal(t, j.path, msgs...)
	return j
}

func restartAt(id uuid.UUID, resumePoint *pb.TimeSpec) *pb.RestartMessage {
	return &pb.RestartMessage{LogId: base64.StdEncoding.EncodeToString(id[:]), ResumePoint: resumePoint}
}

func restart(t *testing.T, dir string, id uuid.UUID) (*Session, error) {
	t.Helper()
	return NewRestartSession(t.Context(), restartAt(id, &pb.TimeSpec{}), noFlushConfig(dir), nil)
}

func sessionUUIDOf(t *testing.T, s *Session) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(strings.TrimSuffix(filepath.Base(s.cacheFileName), ".log"))
	if err != nil {
		t.Fatalf("journal name: %v", err)
	}
	return id
}

// requireUnowned fails if anything still owns the journal at path.
func requireUnowned(t *testing.T, path string) {
	t.Helper()
	c, err := claimJournal(path, 0)
	if errors.Is(err, fs.ErrNotExist) {
		// Retired or parked. The registry must still be free.
		if _, owned := ownedJournals.Load(path); owned {
			t.Errorf("%s is still owned", path)
		}
		return
	}
	if err != nil {
		t.Fatalf("journal is not free: %v", err)
	}
	c.release()
}

// lockAsAnotherProcess takes the advisory lock on path through its own open file
// description, as a second daemon would.
func lockAsAnotherProcess(t *testing.T, path string) (unlock func()) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("flock: %v", err)
	}
	unlock = sync.OnceFunc(func() { _ = f.Close() })
	t.Cleanup(unlock)
	return unlock
}

// silentUpstream accepts a replay and never acknowledges it, which holds a flush
// open until the context is cancelled.
func silentUpstream(t *testing.T, connected chan<- struct{}) string {
	t.Helper()
	return startAckServer(t, func(proc protocol.Processor) {
		select {
		case connected <- struct{}{}:
		default:
		}
		drain(proc)
	})
}

func TestRestartRefusedWhileSessionIsLive(t *testing.T) {
	s := newJournalSession(t)
	dir, id := filepath.Dir(s.cacheFileName), sessionUUIDOf(t, s)
	if _, err := s.HandleClientMessage(secTtyout("before")); err != nil {
		t.Fatalf("ttyout: %v", err)
	}
	before := readBytes(t, s.cacheFileName)

	if s2, err := restart(t, dir, id); s2 != nil || !errors.Is(err, errJournalInUse) {
		t.Fatalf("restart of a live session = %v, %v, want errJournalInUse", s2, err)
	}
	if after := readBytes(t, s.cacheFileName); !bytes.Equal(before, after) {
		t.Errorf("the refused restart changed the journal")
	}
	// The original writer is unaffected.
	if resp, err := s.HandleClientMessage(exitMsg()); err != nil || resp.GetCommitPoint() == nil {
		t.Errorf("exit after refused restart: resp=%v err=%v", resp, err)
	}
}

func TestRestartedSessionIsTheOnlyOwner(t *testing.T) {
	j := newParkedJournal(t, ioAccept(), secTtyout("original"))

	const attempts = 20
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		owners []*Session
	)
	start := make(chan struct{})
	for range attempts {
		wg.Go(func() {
			<-start
			s, err := restart(t, j.dir, j.id)
			if err != nil {
				if !errors.Is(err, errJournalInUse) {
					t.Errorf("refusal = %v, want errJournalInUse", err)
				}
				return
			}
			mu.Lock()
			defer mu.Unlock()
			owners = append(owners, s)
		})
	}
	close(start)
	wg.Wait()
	for _, s := range owners {
		finish(t, s)
	}
	if len(owners) != 1 {
		t.Fatalf("%d concurrent restarts succeeded, want exactly 1", len(owners))
	}
}

func TestRestartRefusedWhileFlushing(t *testing.T) {
	connected := make(chan struct{}, 1)
	cfg := durabilityConfig(silentUpstream(t, connected))
	cfg.RelayCacheDirectory = t.TempDir()
	cfg.ReconnectAttempts = -1
	cfg.MaxReconnectInterval = time.Second
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	id := uuid.NewV4()
	s, err := NewSession(ctx, id, ioAccept().GetAcceptMsg(), cfg, nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if _, err := s.HandleClientMessage(exitMsg()); err != nil {
		t.Fatalf("exit: %v", err)
	}
	// Disconnecting must not give up a journal that is still to be flushed.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-connected

	if s2, err := restart(t, cfg.RelayCacheDirectory, id); s2 != nil || !errors.Is(err, errJournalInUse) {
		t.Errorf("restart during flush = %v, %v, want errJournalInUse", s2, err)
	}
	cancel()
	waitRelaySession(t, s, secWait)
	requireUnowned(t, s.cacheFileName)
}

func TestRestartRefusedDuringOrphanFlush(t *testing.T) {
	j := newParkedJournal(t, ioAccept(), secTtyout("original"))
	connected := make(chan struct{}, 1)
	cfg := durabilityConfig(silentUpstream(t, connected))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	flushed := make(chan error, 1)
	go func() { flushed <- FlushOrphanedFile(ctx, j.path, cfg) }()
	<-connected

	if s, err := restart(t, j.dir, j.id); s != nil || err == nil {
		t.Errorf("restart during orphan flush = %v, %v, want refusal", s, err)
	}
	requireGone(t, j.path) // still under its .flushing name, and not recreated
	cancel()
	<-flushed
	requireUnowned(t, j.path)
}

func TestRestartNeverCreatesAJournal(t *testing.T) {
	for name, suffix := range map[string]string{
		"no journal at all": "",
		"mid-flush":         FlushingSuffix,
		"rejected":          RejectedSuffix,
		"incomplete":        IncompleteSuffix,
		"delivered":         DeliveredSuffix,
	} {
		t.Run(name, func(t *testing.T) {
			j := newParkedJournal(t, ioAccept())
			if err := os.Remove(j.path); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if suffix != "" {
				writeJournal(t, j.path+suffix, ioAccept())
			}
			s, err := restart(t, j.dir, j.id)
			if s != nil || !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("restart = %v, %v, want fs.ErrNotExist", s, err)
			}
			requireGone(t, j.path)
		})
	}
}

// requireRefused restarts the journal and expects a refusal mentioning want,
// with the journal unchanged and not left owned.
func requireRefused(t *testing.T, j parkedJournal, resumePoint *pb.TimeSpec, want string) {
	t.Helper()
	before := readBytes(t, j.path)
	s, err := NewRestartSession(t.Context(), restartAt(j.id, resumePoint), noFlushConfig(j.dir), nil)
	if err == nil {
		finish(t, s)
		t.Fatalf("restart with resume_point %v accepted", resumePoint)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if !bytes.Equal(before, readBytes(t, j.path)) {
		t.Errorf("the refused restart changed the journal")
	}
	requireUnowned(t, j.path)
}

func TestRestartRefusesCompleteJournal(t *testing.T) {
	for name, msgs := range map[string][]*pb.ClientMessage{
		"I/O session":         {ioAccept(), secTtyout("a"), exitMsg()},
		"event-only session":  {eventOnlyAccept(), exitMsg()},
		"records after exit":  {ioAccept(), exitMsg(), secTtyout("late")},
		"exit then torn tail": {ioAccept(), exitMsg()},
	} {
		t.Run(name, func(t *testing.T) {
			j := newParkedJournal(t, msgs...)
			if name == "exit then torn tail" {
				if err := os.WriteFile(j.path, append(readBytes(t, j.path), 0, 0), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			}
			requireRefused(t, j, &pb.TimeSpec{}, "complete")
		})
	}
}

func TestRestartRefusesDamagedJournal(t *testing.T) {
	j := newParkedJournal(t, ioAccept())
	damaged := append(readBytes(t, j.path), "not a framed record"...)
	if err := os.WriteFile(j.path, damaged, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	requireRefused(t, j, &pb.TimeSpec{}, "read cached session")
}

// The journal below holds 3s of I/O, winsize and suspend time.
func TestRestartResumePoint(t *testing.T) {
	journal := func(t *testing.T) parkedJournal {
		kinds := everyKind()
		// ttyout, winsize and suspend, 1s each.
		return newParkedJournal(t, ioAccept(), kinds[1], kinds[5], kinds[6])
	}

	refused := map[string]struct {
		resumePoint *pb.TimeSpec
		want        string
	}{
		"missing":              {nil, "missing"},
		"negative seconds":     {&pb.TimeSpec{TvSec: -1}, "negative seconds"},
		"negative nanoseconds": {&pb.TimeSpec{TvSec: 1, TvNsec: -1}, "out of range"},
		"a whole second of ns": {&pb.TimeSpec{TvNsec: int32(time.Second)}, "out of range"},
		"1ns past the end":     {&pb.TimeSpec{TvSec: 3, TvNsec: 1}, "beyond"},
		"1s past the end":      {&pb.TimeSpec{TvSec: 4}, "beyond"},
		"overflows a Duration": {&pb.TimeSpec{TvSec: math.MaxInt64}, "beyond"},
		"wraps to a small one": {&pb.TimeSpec{TvSec: 1 << 55}, "beyond"},
	}
	for name, tc := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			requireRefused(t, journal(t), tc.resumePoint, tc.want)
		})
	}

	for name, resumePoint := range map[string]*pb.TimeSpec{
		"start":       {},
		"inside":      {TvSec: 2, TvNsec: 999999999},
		"exactly end": {TvSec: 3},
	} {
		t.Run("accepted/"+name, func(t *testing.T) {
			j := journal(t)
			s, err := NewRestartSession(t.Context(), restartAt(j.id, resumePoint), noFlushConfig(j.dir), nil)
			if err != nil {
				t.Fatalf("NewRestartSession: %v", err)
			}
			defer finish(t, s)
			// Commit points continue from the resume_point.
			resp, err := s.HandleClientMessage(exitMsg())
			if err != nil {
				t.Fatalf("exit: %v", err)
			}
			if got := protocol.DelayDuration(resp.GetCommitPoint()); got != protocol.DelayDuration(resumePoint) {
				t.Errorf("commit point = %v, want %v", got, resumePoint)
			}
		})
	}
}

// Close must free an incomplete journal before it returns: the client may
// reconnect at once. Appended records follow the earlier ones.
func TestRestartSucceedsOnceTheWriterIsGone(t *testing.T) {
	first := newJournalSession(t)
	dir, id := filepath.Dir(first.cacheFileName), sessionUUIDOf(t, first)
	if _, err := first.HandleClientMessage(secTtyout("one")); err != nil {
		t.Fatalf("ttyout: %v", err)
	}
	s := first
	for _, data := range []string{"two", "three"} {
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		next, err := restart(t, dir, id)
		if err != nil {
			t.Fatalf("restart after Close: %v", err)
		}
		t.Cleanup(func() { finish(t, next) })
		// The closed session's runner finishing must not free the new claim.
		s.Wait()
		if extra, err := restart(t, dir, id); extra != nil || !errors.Is(err, errJournalInUse) {
			t.Fatalf("second restart = %v, %v, want errJournalInUse", extra, err)
		}
		if _, err := next.HandleClientMessage(secTtyout(data)); err != nil {
			t.Fatalf("ttyout: %v", err)
		}
		s = next
	}

	var got []string
	for _, msg := range wholeRecords(t, s.cacheFileName)[1:] {
		got = append(got, string(msg.GetTtyoutBuf().GetData()))
	}
	if want := []string{"one", "two", "three"}; !slices.Equal(got, want) {
		t.Errorf("journal I/O = %v, want %v", got, want)
	}
}

func TestRestartSucceedsAfterCancelledSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	dir := t.TempDir()
	id := uuid.NewV4()
	s, err := NewSession(ctx, id, ioAccept().GetAcceptMsg(), noFlushConfig(dir), nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	cancel()
	s.Wait()
	next, err := restart(t, dir, id)
	if err != nil {
		t.Fatalf("restart after cancellation: %v", err)
	}
	finish(t, next)
}

func TestRestartRefusedWhileAnotherProcessHoldsTheJournal(t *testing.T) {
	j := newParkedJournal(t, ioAccept())
	unlock := lockAsAnotherProcess(t, j.path)
	if s, err := restart(t, j.dir, j.id); s != nil || !errors.Is(err, errJournalInUse) {
		t.Fatalf("restart = %v, %v, want errJournalInUse", s, err)
	}
	unlock()
	s, err := restart(t, j.dir, j.id)
	if err != nil {
		t.Fatalf("restart after the lock was dropped: %v", err)
	}
	finish(t, s)
}

// A lock taken on a file that was retired or renamed before the lock was granted
// must not count as owning the path.
func TestCheckStillNamed(t *testing.T) {
	cases := map[string]struct {
		change func(path string) error
		gone   bool
	}{
		"unchanged": {func(string) error { return nil }, false},
		"removed":   {os.Remove, true},
		"renamed":   {func(p string) error { return os.Rename(p, p+FlushingSuffix) }, true},
		"replaced": {func(p string) error {
			if err := os.Rename(p, p+DeliveredSuffix); err != nil {
				return err
			}
			return os.WriteFile(p, nil, 0o600)
		}, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := newParkedJournal(t, ioAccept()).path
			f, err := os.Open(path)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer f.Close()
			if err := tc.change(path); err != nil {
				t.Fatalf("change: %v", err)
			}
			err = checkStillNamed(f, path)
			if tc.gone != errors.Is(err, fs.ErrNotExist) || (!tc.gone && err != nil) {
				t.Errorf("checkStillNamed = %v, want gone=%v", err, tc.gone)
			}
		})
	}
}

// Some filesystems implement flock with per-process locks, which do not exclude
// a second owner in the same process. The registry must, on its own, including
// for the name a journal carries while it is being flushed.
func TestOwnershipDoesNotRestOnTheFileLockAlone(t *testing.T) {
	j := newParkedJournal(t, ioAccept())
	c, err := claimJournal(j.path, 0)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	defer c.release()
	if err := syscall.Flock(int(c.file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if s, err := restart(t, j.dir, j.id); s != nil || !errors.Is(err, errJournalInUse) {
		t.Errorf("restart = %v, %v, want errJournalInUse", s, err)
	}
	if err := os.Rename(j.path, j.path+FlushingSuffix); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if other, err := claimJournal(j.path+FlushingSuffix, 0); !errors.Is(err, errJournalInUse) {
		t.Errorf("claim under the .flushing name = %v, %v, want errJournalInUse", other, err)
	}
}

// A session's journal is locked against other processes, too.
func TestLiveSessionHoldsTheJournalLock(t *testing.T) {
	s := newJournalSession(t)
	f, err := os.Open(s.cacheFileName)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("flock of a live journal = %v, want EWOULDBLOCK", err)
	}
}

func TestNewSessionRefusesAnExistingJournal(t *testing.T) {
	j := newParkedJournal(t, ioAccept(), secTtyout("someone else's"))
	before := readBytes(t, j.path)
	s, err := NewSession(t.Context(), j.id, ioAccept().GetAcceptMsg(), noFlushConfig(j.dir), nil)
	if s != nil || err == nil || !strings.Contains(err.Error(), "already holds a session") {
		t.Fatalf("NewSession = %v, %v, want refusal", s, err)
	}
	if !bytes.Equal(before, readBytes(t, j.path)) {
		t.Errorf("the refused session changed the journal")
	}
	requireUnowned(t, j.path)
}

func TestOrphanRecoveryLeavesOwnedJournals(t *testing.T) {
	var connections atomic.Int32
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	})
	defer wg.Wait()
	defer l.Close()
	cfg := durabilityConfig(l.Addr().String())

	live := newJournalSession(t)
	other := newParkedJournal(t, ioAccept())
	lockAsAnotherProcess(t, other.path)
	midFlush := newParkedJournal(t, ioAccept())
	if err := os.Rename(midFlush.path, midFlush.path+FlushingSuffix); err != nil {
		t.Fatalf("rename: %v", err)
	}
	lockAsAnotherProcess(t, midFlush.path+FlushingSuffix)

	for _, path := range []string{live.cacheFileName, other.path} {
		before := readBytes(t, path)
		if err := FlushOrphanedFile(t.Context(), path, cfg); err != nil {
			t.Errorf("FlushOrphanedFile(%s): %v", path, err)
		}
		if !bytes.Equal(before, readBytes(t, path)) {
			t.Errorf("%s was altered", path)
		}
		requireGone(t, path+FlushingSuffix, path+IncompleteSuffix)
	}

	cfg.RelayCacheDirectory = midFlush.dir
	files, err := ScanOrphans(cfg)
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("ScanOrphans = %v, want nothing while another process is flushing", files)
	}
	requireExists(t, midFlush.path+FlushingSuffix, "another process is flushing it")

	if n := connections.Load(); n != 0 {
		t.Errorf("%d connections to the upstream, want none", n)
	}
}

// Whichever of restart and orphan recovery gets the journal first, the other
// stays out, and no record is lost.
func TestRestartRacingOrphanFlush(t *testing.T) {
	cfg := durabilityConfig(freeAddrNoListener(t))
	for range 50 {
		j := newParkedJournal(t, ioAccept(), secTtyout("original"))
		var (
			wg sync.WaitGroup
			s  *Session
		)
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_ = FlushOrphanedFile(t.Context(), j.path, cfg) // the upstream is down
		})
		wg.Go(func() {
			<-start
			s, _ = restart(t, j.dir, j.id)
		})
		close(start)
		wg.Wait()

		want := []string{"original"}
		if s != nil {
			if _, err := s.HandleClientMessage(secTtyout("resumed")); err != nil {
				t.Fatalf("ttyout: %v", err)
			}
			finish(t, s)
			want = append(want, "resumed")
		}
		var got []string
		for _, msg := range wholeRecords(t, j.path)[1:] {
			got = append(got, string(msg.GetTtyoutBuf().GetData()))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("journal I/O = %v, want %v", got, want)
		}
		requireGone(t, j.path+FlushingSuffix)
		requireUnowned(t, j.path)
	}
}

// Every way a session or a recovery pass ends must give the journal up.
func TestJournalIsReleasedWhenItsOwnerFinishes(t *testing.T) {
	refusal := refusals()[0]
	var connections atomic.Int32
	upstreams := map[string]func(t *testing.T) string{
		"delivered": func(t *testing.T) string {
			server, err := newMockUpstreamServer(t, "127.0.0.1:0")
			if err != nil {
				t.Fatalf("mock upstream: %v", err)
			}
			t.Cleanup(server.Close)
			return server.Addr()
		},
		"rejected":    func(t *testing.T) string { return refusingUpstream(t, refusal, &connections) },
		"unreachable": freeAddrNoListener,
	}
	for name, upstream := range upstreams {
		t.Run("session/"+name, func(t *testing.T) {
			cfg := durabilityConfig(upstream(t))
			cfg.RelayCacheDirectory = t.TempDir()
			cfg.ReconnectAttempts = 1
			cfg.MaxReconnectInterval = 10 * time.Millisecond
			s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, nil)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := s.HandleClientMessage(exitMsg()); err != nil {
				t.Fatalf("exit: %v", err)
			}
			waitRelaySession(t, s, 2*secWait)
			requireUnowned(t, s.cacheFileName)
		})
		t.Run("orphan/"+name, func(t *testing.T) {
			j := newParkedJournal(t, ioAccept(), exitMsg())
			_ = FlushOrphanedFile(t.Context(), j.path, durabilityConfig(upstream(t)))
			requireUnowned(t, j.path)
		})
	}
}
