// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/failed_journal_test.go
package relay

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"uuid"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
)

// journalOnDisk is where a session's journal is now: under its own name, or
// parked because it failed.
func journalOnDisk(s *Session) string {
	if _, err := os.Lstat(s.cacheFileName + FailedSuffix); err == nil {
		return s.cacheFileName + FailedSuffix
	}
	return s.cacheFileName
}

// forgetFailure stands for a restart of the daemon, after which only what is on
// disk still tells that a journal failed.
func forgetFailure(path string) { failedJournals.Delete(journalKey(path)) }

// interruptedSession is an I/O session holding two seconds of output.
func interruptedSession(t *testing.T) *Session {
	t.Helper()
	s := newJournalSession(t)
	for _, data := range []string{"one", "two"} {
		if _, err := s.HandleClientMessage(secTtyout(data)); err != nil {
			t.Fatalf("output: %v", err)
		}
	}
	return s
}

// storeAndCommit journals msg and then makes it durable, as the handler does for
// a record it is about to acknowledge.
func storeAndCommit(s *Session, msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	resp, err := s.HandleClientMessage(msg)
	if err == nil {
		err = s.Commit()
	}
	return resp, err
}

func requireFailedRestartRefused(t *testing.T, s *Session) {
	t.Helper()
	dir, id := filepath.Dir(s.cacheFileName), sessionUUIDOf(t, s)
	for _, at := range []*pb.TimeSpec{{}, {TvSec: 1}, {TvSec: 2}} {
		got, err := NewRestartSession(t.Context(), restartAt(id, at), noFlushConfig(dir), nil)
		if got != nil {
			_ = got.Close()
			got.Wait()
		}
		if !errors.Is(err, errJournalFailed) {
			t.Errorf("restart at %v = %v, want errJournalFailed", at, err)
		}
	}
}

// requireParked checks that the failed journal of s is kept under FailedSuffix,
// is refused a restart also after a daemon restart, and is never delivered.
func requireParked(t *testing.T, s *Session) {
	t.Helper()
	parked := s.cacheFileName + FailedSuffix
	kept := readBytes(t, parked)
	if !bytes.Contains(kept, []byte("two")) {
		t.Errorf("parked journal lost acknowledged output: %q", kept)
	}
	requireGone(t, s.cacheFileName)
	requireUnowned(t, s.cacheFileName)
	requireFailedRestartRefused(t, s)

	forgetFailure(s.cacheFileName)
	dir := filepath.Dir(s.cacheFileName)
	if got, err := restart(t, dir, sessionUUIDOf(t, s)); got != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("restart after a daemon restart = %v, %v, want no journal", got, err)
	}
	var dials atomic.Int32
	ctx := withDialer(t.Context(), func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
		dials.Add(1)
		return nil, errors.New("unreachable")
	})
	if err := RecoverOrphans(ctx, noFlushConfig(dir)); err != nil {
		t.Errorf("orphan recovery: %v", err)
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("orphan recovery tried to deliver a failed journal %d times", n)
	}
	if !bytes.Equal(kept, readBytes(t, parked)) {
		t.Errorf("the parked journal changed")
	}
}

func TestFailedJournalCannotBeResumed(t *testing.T) {
	faults := map[string]faultyFile{
		"write fails":              {writeErr: syscall.ENOSPC},
		"short write":              {writeErr: syscall.EIO, short: true},
		"short write, no truncate": {writeErr: syscall.EIO, short: true, truncateErr: syscall.EIO},
		"fsync fails":              {syncErr: syscall.EIO},
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			s := interruptedSession(t)
			f := fault
			injectFaults(s, &f)
			if resp, err := storeAndCommit(s, secTtyout("lost")); resp != nil || err == nil {
				t.Fatalf("failing message: resp=%v err=%v", resp, err)
			}
			// Parked before the error is reported, not when the session ends.
			if _, err := os.Lstat(s.cacheFileName + FailedSuffix); err != nil {
				t.Errorf("not parked when the failure was returned: %v", err)
			}
			requireFailedRestartRefused(t, s)
			_ = s.Close() // reports the failure again
			s.Wait()
			requireParked(t, s)
		})
	}
}

// The disconnect and the server shutdown seal the journal too, and a failure
// there has no later message to report it on.
func TestJournalFailingAsItIsSealedCannotBeResumed(t *testing.T) {
	faults := map[string]faultyFile{
		"fsync fails": {syncErr: syscall.EIO},
		"close fails": {closeErr: syscall.EIO},
	}
	seals := map[string]func(t *testing.T, s *Session){
		"client disconnect": func(t *testing.T, s *Session) {
			if err := s.Close(); !errors.Is(err, syscall.EIO) {
				t.Errorf("Close = %v, want EIO", err)
			}
		},
		"shutdown": func(_ *testing.T, s *Session) {
			s.cancel()
			s.Wait()
		},
	}
	for faultName, fault := range faults {
		for sealName, seal := range seals {
			t.Run(faultName+"/"+sealName, func(t *testing.T) {
				s := interruptedSession(t)
				f := fault
				injectFaults(s, &f)
				seal(t, s)
				_ = s.Close()
				s.Wait()
				requireParked(t, s)
			})
		}
	}
}

func TestFailedJournalThatCannotBeParkedIsStillRefused(t *testing.T) {
	s := interruptedSession(t)
	// A directory that takes no new name makes the rename fail.
	if os.Geteuid() == 0 {
		t.Skip("root renames in a read-only directory")
	}
	dir := filepath.Dir(s.cacheFileName)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Errorf("chmod: %v", err)
		}
	})
	injectFaults(s, &faultyFile{syncErr: syscall.EIO})
	if _, err := storeAndCommit(s, secTtyout("lost")); !errors.Is(err, syscall.EIO) {
		t.Fatalf("failing message: %v, want EIO", err)
	}
	_ = s.Close()
	s.Wait()
	if !bytes.Contains(readBytes(t, s.cacheFileName), []byte("two")) {
		t.Errorf("journal lost acknowledged output")
	}
	requireFailedRestartRefused(t, s)
	requireFailedRestartRefused(t, s)
}

// A complete journal cannot be resumed anyway and keeps its name, so that it is
// still forwarded.
func TestCompleteJournalThatFailsStaysDeliverable(t *testing.T) {
	faults := map[string]faultyFile{
		"fsync fails": {syncErr: syscall.EIO},
		"close fails": {closeErr: syscall.EIO},
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			s := interruptedSession(t)
			f := fault
			injectFaults(s, &f)
			if resp, err := s.HandleClientMessage(exitMsg()); resp != nil || !errors.Is(err, syscall.EIO) {
				t.Fatalf("exit: resp=%v err=%v, want no response and EIO", resp, err)
			}
			requireGone(t, s.cacheFileName+FailedSuffix)
			requireFailedRestartRefused(t, s)
			s.cancel()
			s.Wait()
			requireFailedRestartRefused(t, s)
			files, err := ScanOrphans(noFlushConfig(filepath.Dir(s.cacheFileName)))
			if err != nil || len(files) != 1 || files[0] != s.cacheFileName {
				t.Errorf("orphans = %v, %v, want the complete journal", files, err)
			}
		})
	}
}

// failingSync cuts a journal for real and then fails to make that durable.
type failingSync struct{ *os.File }

func (failingSync) Sync() error { return syscall.EIO }

func TestJournalFailingAsItsTornTailIsDroppedCannotBeResumed(t *testing.T) {
	j, data := tornJournal(t, []byte{0, 0}, ioAccept(), secTtyout("kept"))
	f, err := os.OpenFile(j.path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()

	if err := dropTornTail(failingSync{f}, int64(len(data)-2), "log-id"); !errors.Is(err, syscall.EIO) {
		t.Fatalf("dropTornTail = %v, want EIO", err)
	}
	if !bytes.Equal(readBytes(t, j.path+FailedSuffix), data[:len(data)-2]) {
		t.Errorf("parked journal does not hold the whole records")
	}
	if got, err := restart(t, j.dir, j.id); got != nil || !errors.Is(err, errJournalFailed) {
		t.Errorf("restart = %v, %v, want errJournalFailed", got, err)
	}
}

// Nothing was acknowledged for a session whose accept never reached the
// journal, so there is nothing to keep.
func TestJournalWithoutARecordIsNotParked(t *testing.T) {
	path := filepath.Join(t.TempDir(), uuid.NewV4().String()+".log")
	writeJournal(t, path)
	j, err := openJournal(path, os.O_APPEND|os.O_WRONLY)
	if err != nil {
		t.Fatalf("openJournal: %v", err)
	}
	j.file = &faultyFile{journalFile: j.file, writeErr: syscall.ENOSPC}
	if err := j.append(ioAccept()); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("append = %v, want ENOSPC", err)
	}
	j.discard()
	requireGone(t, path, path+FailedSuffix)
}

// A restart racing the failure is refused one way or the other.
func TestRestartRacingAJournalFailureNeverSucceeds(t *testing.T) {
	for range 20 {
		s := interruptedSession(t)
		injectFaults(s, &faultyFile{syncErr: syscall.EIO})
		dir, id := filepath.Dir(s.cacheFileName), sessionUUIDOf(t, s)

		var wg sync.WaitGroup
		started := make(chan struct{})
		wg.Go(func() {
			for i := range 50 {
				if i == 1 {
					close(started)
				}
				got, err := NewRestartSession(t.Context(), restartAt(id, &pb.TimeSpec{}), noFlushConfig(dir), nil)
				if err == nil {
					t.Errorf("restart succeeded")
					_ = got.Close()
					got.Wait()
					return
				}
			}
		})
		<-started
		_, _ = s.HandleClientMessage(secTtyout("lost"))
		_ = s.Close()
		wg.Wait()
		s.Wait()
	}
}

// One session's failure says nothing about another's journal.
func TestFailedJournalDoesNotBlockOtherRestarts(t *testing.T) {
	broken := interruptedSession(t)
	injectFaults(broken, &faultyFile{syncErr: syscall.EIO})
	_, _ = broken.HandleClientMessage(secTtyout("lost"))

	healthy := interruptedSession(t)
	if err := healthy.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	healthy.Wait()
	s, err := restart(t, filepath.Dir(healthy.cacheFileName), sessionUUIDOf(t, healthy))
	if err != nil {
		t.Fatalf("restart after a clean interruption: %v", err)
	}
	defer func() { _ = s.Close(); s.Wait() }()
	if _, err := s.HandleClientMessage(secTtyout("resumed")); err != nil {
		t.Errorf("resumed output: %v", err)
	}
}
