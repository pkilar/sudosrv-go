// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
	"uuid"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// faultyFile wraps a session's real journal file so a test can make single
// operations fail. It also records whether anything written is still unsynced.
type faultyFile struct {
	journalFile
	writeErr    error
	short       bool // with writeErr: half of the record reaches the file first
	truncateErr error
	syncErr     error
	closeErr    error
	unsynced    bool
}

func (f *faultyFile) Write(p []byte) (int, error) {
	f.unsynced = true
	if f.writeErr == nil {
		return f.journalFile.Write(p)
	}
	if !f.short {
		return 0, f.writeErr
	}
	n, err := f.journalFile.Write(p[:len(p)/2])
	return n, errors.Join(f.writeErr, err)
}

func (f *faultyFile) Truncate(size int64) error {
	if f.truncateErr != nil {
		return f.truncateErr
	}
	return f.journalFile.Truncate(size)
}

func (f *faultyFile) Sync() error {
	if f.syncErr != nil {
		return f.syncErr
	}
	f.unsynced = false
	return f.journalFile.Sync()
}

func (f *faultyFile) Close() error {
	return errors.Join(f.journalFile.Close(), f.closeErr)
}

// wrapJournal puts wrapper's methods in front of the session's journal file.
func wrapJournal(s *Session, wrap func(real journalFile) journalFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.journal.file = wrap(s.journal.file)
}

func injectFaults(s *Session, f *faultyFile) {
	wrapJournal(s, func(real journalFile) journalFile {
		f.journalFile = real
		return f
	})
}

// newJournalSession starts an I/O session that never tries to flush upstream,
// so its journal stays where the test can read it.
func newJournalSession(t *testing.T) *Session {
	t.Helper()
	s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(), noFlushConfig(t.TempDir()), nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		_ = s.Close() // tests that care about the error call Close themselves
		s.Wait()
	})
	// handleAccept replays the accept to obtain the log_id.
	if _, err := s.HandleClientMessage(ioAccept()); err != nil {
		t.Fatalf("accept replay: %v", err)
	}
	return s
}

// wholeRecords reads a journal and fails the test unless it ends exactly on a
// record boundary.
func wholeRecords(t *testing.T, path string) []*pb.ClientMessage {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	defer f.Close()
	var msgs []*pb.ClientMessage
	for {
		msg, err := readProtoMessage(f)
		if errors.Is(err, io.EOF) {
			return msgs
		}
		if err != nil {
			t.Fatalf("journal record %d: %v", len(msgs), err)
		}
		msgs = append(msgs, msg)
	}
}

// everyKind is one message of each type an active session can receive.
func everyKind() []*pb.ClientMessage {
	buf := func() *pb.IoBuffer { return &pb.IoBuffer{Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("x")} }
	return []*pb.ClientMessage{
		{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: buf()}},
		{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: buf()}},
		{Type: &pb.ClientMessage_StdinBuf{StdinBuf: buf()}},
		{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: buf()}},
		{Type: &pb.ClientMessage_StderrBuf{StderrBuf: buf()}},
		{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: &pb.TimeSpec{TvSec: 1}, Rows: 24, Cols: 80}}},
		{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: &pb.TimeSpec{TvSec: 1}, Signal: "TSTP"}}},
		{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{AlertTime: &pb.TimeSpec{TvSec: 3}, Reason: "alert"}}},
		{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{SubmitTime: &pb.TimeSpec{TvSec: 4}, Reason: "denied", InfoMsgs: identified()}}},
		subCommandAccept("/usr/bin/id"),
		exitMsg(),
	}
}

func TestRelayMessageIsInJournalWhenHandled(t *testing.T) {
	s := newJournalSession(t)
	for i, msg := range everyKind() {
		if _, err := s.HandleClientMessage(msg); err != nil {
			t.Fatalf("message %d (%T): %v", i, msg.Type, err)
		}
		got := wholeRecords(t, s.cacheFileName)
		if len(got) != i+2 { // the AcceptMessage opens the journal
			t.Fatalf("after message %d the journal holds %d records, want %d", i, len(got), i+2)
		}
		if !proto.Equal(got[i+1], msg) {
			t.Fatalf("journal record %d = %v, want %v", i+1, got[i+1], msg)
		}
	}
}

// What a commit_point covers is on disk: the records once Commit returns, for
// the ones sent while the session runs, and the whole journal before the exit is
// answered.
func TestRelayCommitPointFollowsFsync(t *testing.T) {
	s := newJournalSession(t)
	f := &faultyFile{}
	injectFaults(s, f)

	for _, data := range []string{"first", "second"} {
		if resp, err := s.HandleClientMessage(secTtyout(data)); err != nil || resp != nil {
			t.Fatalf("output: resp=%v err=%v", resp, err)
		}
		if !f.unsynced {
			t.Fatal("the record was synced with no commit point to cover it")
		}
		if err := s.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if f.unsynced {
			t.Errorf("Commit returned with %q unsynced", data)
		}
	}

	resp, err := s.HandleClientMessage(exitMsg())
	if err != nil || resp.GetCommitPoint() == nil {
		t.Fatalf("exit: resp=%v err=%v", resp, err)
	}
	if f.unsynced {
		t.Error("commit point for the exit returned with unsynced records")
	}
	if err := s.Commit(); err == nil {
		t.Error("Commit after the exit succeeded")
	}
}

func TestRelayNoCommitPointAfterJournalFailure(t *testing.T) {
	injected := errors.New("injected failure")
	truncateFailed := errors.New("injected truncate failure")
	faults := []struct {
		name      string
		fault     faultyFile
		closeFile bool // close the descriptor under the session
		exitOnly  bool // only the final commit point closes the journal
		torn      bool // the partial record could not be cut off
		want      error
	}{
		{name: "device full", fault: faultyFile{writeErr: syscall.ENOSPC}, want: syscall.ENOSPC},
		{name: "short write", fault: faultyFile{writeErr: injected, short: true}, want: injected},
		{name: "short write and truncate fails", fault: faultyFile{writeErr: injected, short: true, truncateErr: truncateFailed}, torn: true, want: truncateFailed},
		{name: "fsync fails", fault: faultyFile{syncErr: injected}, want: injected},
		{name: "close fails", fault: faultyFile{closeErr: injected}, exitOnly: true, want: injected},
		{name: "descriptor closed", closeFile: true, want: os.ErrClosed},
	}
	triggers := []struct {
		name string
		msg  *pb.ClientMessage
	}{
		{"interim commit", secTtyout("trigger")},
		{"final commit", exitMsg()},
	}

	for _, fault := range faults {
		for _, trigger := range triggers {
			if fault.exitOnly && trigger.msg.GetExitMsg() == nil {
				continue
			}
			t.Run(fault.name+"/"+trigger.name, func(t *testing.T) {
				s := newJournalSession(t)
				if _, err := s.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{AlertTime: &pb.TimeSpec{TvSec: 1}, Reason: "before"}}}); err != nil {
					t.Fatalf("message before the failure: %v", err)
				}
				f := fault.fault
				injectFaults(s, &f)
				if fault.closeFile {
					if err := f.journalFile.Close(); err != nil {
						t.Fatalf("close: %v", err)
					}
				}

				resp, err := s.HandleClientMessage(trigger.msg)
				if err == nil && trigger.msg.GetExitMsg() == nil {
					err = s.Commit()
				}
				if resp != nil || !errors.Is(err, fault.want) {
					t.Fatalf("failing call: resp=%v err=%v, want no response and %v", resp, err, fault.want)
				}

				// The device "recovering" must not matter.
				s.mu.Lock()
				f.writeErr, f.syncErr, f.closeErr, f.truncateErr = nil, nil, nil, nil
				s.mu.Unlock()

				var size int64
				if !fault.closeFile {
					size = fileSize(t, journalOnDisk(s))
				}
				if err := s.Commit(); err == nil {
					t.Error("Commit after the failure succeeded")
				}
				later := append(everyKind(), ioAccept())
				for _, msg := range later {
					resp, err := s.HandleClientMessage(msg)
					if resp != nil || err == nil {
						t.Fatalf("%T after the failure: resp=%v err=%v, want refusal", msg.Type, resp, err)
					}
				}
				if fault.closeFile {
					return
				}
				if got := fileSize(t, journalOnDisk(s)); got != size {
					t.Errorf("journal grew from %d to %d bytes after the failure", size, got)
				}
				if !fault.torn {
					got := wholeRecords(t, journalOnDisk(s))
					if len(got) < 2 || got[1].GetAlertMsg().GetReason() != "before" {
						t.Errorf("record acknowledged before the failure is missing: %v", got)
					}
				}
			})
		}
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	return info.Size()
}

func TestRelayNewSessionRefusesUnwritableJournal(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, path string)
		want  error
	}{
		{name: "device full", want: syscall.ENOSPC, setup: func(t *testing.T, path string) {
			if _, err := os.Stat("/dev/full"); errors.Is(err, fs.ErrNotExist) {
				t.Skip("no /dev/full")
			}
			if err := os.Symlink("/dev/full", path); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		}},
		{name: "path is a directory", want: syscall.EISDIR, setup: func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		}},
	}
	for _, tc := range cases {
		for _, iobufs := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/iobufs=%v", tc.name, iobufs), func(t *testing.T) {
				dir := t.TempDir()
				id := uuid.NewV4()
				tc.setup(t, filepath.Join(dir, id.String()+".log"))
				accept := ioAccept().GetAcceptMsg()
				accept.ExpectIobufs = iobufs

				s, err := NewSession(t.Context(), id, accept, noFlushConfig(dir), func() {
					t.Error("onDone called for a session that was refused")
				})
				if s != nil || !errors.Is(err, tc.want) {
					t.Fatalf("NewSession = %v, %v, want nil and %v", s, err, tc.want)
				}
			})
		}
	}
}

// A commit point needs the journal's directory entry to be durable too.
func TestRelayNoCommitPointWhenDirectoryCannotBeSynced(t *testing.T) {
	for _, msg := range []*pb.ClientMessage{secTtyout("trigger"), exitMsg()} {
		s := newJournalSession(t)
		if err := os.RemoveAll(filepath.Dir(s.cacheFileName)); err != nil {
			t.Fatalf("remove cache directory: %v", err)
		}
		resp, err := s.HandleClientMessage(msg)
		if err == nil && msg.GetExitMsg() == nil {
			err = s.Commit()
		}
		if resp != nil || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%T: resp=%v err=%v, want no response and %v", msg.Type, resp, err, fs.ErrNotExist)
		}
	}
}

// Stands in for server shutdown: the context is cancelled and the connection
// closes the session right behind the last acknowledged message.
func TestRelayShutdownKeepsAcknowledgedMessages(t *testing.T) {
	const messages = 100
	for i := range 20 {
		cancelFirst := i%2 == 0
		ctx, cancel := context.WithCancel(t.Context())
		s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), noFlushConfig(t.TempDir()), nil)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		for n := range messages {
			if _, err := s.HandleClientMessage(secTtyout("x")); err != nil {
				t.Fatalf("message %d: %v", n, err)
			}
		}
		if cancelFirst {
			cancel()
			if _, err := s.HandleClientMessage(secTtyout("late")); err == nil {
				t.Fatal("message accepted after cancellation")
			}
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := len(wholeRecords(t, s.cacheFileName)); got != messages+1 {
			t.Fatalf("cancelFirst=%v: journal holds %d records after Close, want %d", cancelFirst, got, messages+1)
		}
		cancel()
		s.Wait()
	}
}

// Every message that was accepted, and no message that was refused, is in the
// journal, however Close or cancellation interleaves with the senders.
func TestRelayConcurrentShutdownJournalsExactlyTheAccepted(t *testing.T) {
	const senders = 50
	for i := range 20 {
		ctx, cancel := context.WithCancel(t.Context())
		s, err := NewSession(ctx, uuid.NewV4(), ioAccept().GetAcceptMsg(), noFlushConfig(t.TempDir()), nil)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			accepted []string
		)
		start := make(chan struct{})
		for n := range senders {
			data := fmt.Sprintf("%02d", n)
			wg.Go(func() {
				<-start
				if _, err := s.HandleClientMessage(secTtyout(data)); err == nil {
					mu.Lock()
					defer mu.Unlock()
					accepted = append(accepted, data)
				}
			})
		}
		wg.Go(func() {
			<-start
			if i%2 == 0 {
				cancel()
			}
			if err := s.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
		close(start)
		wg.Wait()
		s.Wait()
		cancel()

		var journalled []string
		for _, msg := range wholeRecords(t, s.cacheFileName)[1:] {
			journalled = append(journalled, string(msg.GetTtyoutBuf().GetData()))
		}
		slices.Sort(accepted)
		slices.Sort(journalled)
		if !slices.Equal(accepted, journalled) {
			t.Fatalf("accepted %v\njournalled %v", accepted, journalled)
		}
	}
}

func TestRelayNothingJournalledAfterExit(t *testing.T) {
	// No accept replay yet: even that must not be answered after the exit.
	s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(), noFlushConfig(t.TempDir()), nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer s.Wait()
	if _, err := s.HandleClientMessage(exitMsg()); err != nil {
		t.Fatalf("exit: %v", err)
	}
	for _, msg := range append(everyKind(), ioAccept()) {
		if resp, err := s.HandleClientMessage(msg); resp != nil || err == nil {
			t.Fatalf("%T after exit: resp=%v err=%v, want refusal", msg.Type, resp, err)
		}
	}
	if got := len(wholeRecords(t, s.cacheFileName)); got != 2 {
		t.Errorf("journal holds %d records, want accept and exit only", got)
	}
}

func TestRelayCloseReportsSyncFailure(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancelFirst=%v", cancelFirst), func(t *testing.T) {
			injected := errors.New("injected fsync failure")
			s := newJournalSession(t)
			injectFaults(s, &faultyFile{syncErr: injected})
			if cancelFirst {
				// The runner seals the journal itself; Close must still report it.
				s.cancel()
				s.Wait()
			}
			for range 2 {
				if err := s.Close(); !errors.Is(err, injected) {
					t.Fatalf("Close = %v, want %v", err, injected)
				}
			}
		})
	}
}

// The client is not told the session is committed, but a journal that holds the
// ExitMessage is still forwarded.
func TestRelayUnsyncedExitIsStillForwarded(t *testing.T) {
	server, err := newMockUpstreamServer(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock upstream: %v", err)
	}
	defer server.Close()

	cfg := durabilityConfig(server.Addr())
	cfg.RelayCacheDirectory = t.TempDir()
	cfg.ReconnectAttempts = -1
	cfg.MaxReconnectInterval = time.Second
	s, err := NewSession(t.Context(), uuid.NewV4(), ioAccept().GetAcceptMsg(), cfg, nil)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	injected := errors.New("injected fsync failure")
	injectFaults(s, &faultyFile{syncErr: injected})

	resp, err := s.HandleClientMessage(exitMsg())
	if resp != nil || !errors.Is(err, injected) {
		t.Fatalf("exit: resp=%v err=%v, want no response and %v", resp, err, injected)
	}
	waitRelaySession(t, s, 2*secWait)
	requireGone(t, s.cacheFileName) // retired only after the upstream's commit point
}
