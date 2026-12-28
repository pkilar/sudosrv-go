// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/security_regression_test.go
package relay

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// secWait only bounds a test that is about to fail.
const secWait = 5 * time.Second

// noFlushConfig keeps a session in its write phase: nothing is sent upstream.
func noFlushConfig(dir string) *config.RelayConfig {
	return &config.RelayConfig{RelayCacheDirectory: dir, ReconnectAttempts: 0, UpstreamHost: "127.0.0.1:0"}
}

func secTtyout(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte(data),
	}}}
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func requireGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s should not exist (stat error: %v)", path, err)
		}
	}
}

// restartLayout is a cache directory holding one journal, with a decoy journal
// next to the directory that a restart must never be able to open.
type restartLayout struct {
	cacheDir, journal, decoy string
	id                       uuid.UUID
}

func newRestartLayout(t *testing.T) restartLayout {
	t.Helper()
	root := t.TempDir()
	l := restartLayout{
		cacheDir: filepath.Join(root, "cache"),
		decoy:    filepath.Join(root, "outside.log"),
		id:       uuid.MustParse("5b3f2c1a-9d8e-4f70-8a61-0c2b4d6e8f10"),
	}
	l.journal = filepath.Join(l.cacheDir, l.id.String()+".log")
	if err := os.Mkdir(l.cacheDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeJournal(t, l.journal, ioAccept(), secTtyout("original"))
	if err := os.WriteFile(l.decoy, []byte("original"), 0o600); err != nil {
		t.Fatalf("write %s: %v", l.decoy, err)
	}
	return l
}

func restartMessage(logID []byte) *pb.RestartMessage {
	return &pb.RestartMessage{
		LogId:       base64.StdEncoding.EncodeToString(logID),
		ResumePoint: &pb.TimeSpec{}, // the start of the session
	}
}

// finish closes a session and waits for its goroutine.
func finish(t *testing.T, s *Session) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	waitRelaySession(t, s, secWait)
}

// Pins that only the 16 UUID bytes of a log_id choose the journal. If the rest
// were used as a path, an unauthenticated client could append to any *.log file
// the daemon can write.
func TestRestartIgnoresPathBytesAfterUUIDInLogID(t *testing.T) {
	for name, suffix := range map[string]func(restartLayout) string{
		"parent traversal": func(restartLayout) string { return "/../../outside" },
		"absolute path":    func(l restartLayout) string { return strings.TrimSuffix(l.decoy, ".log") },
	} {
		t.Run(name, func(t *testing.T) {
			l := newRestartLayout(t)
			logID := append(slices.Clone(l.id[:]), suffix(l)...)

			s, err := NewRestartSession(t.Context(), restartMessage(logID), noFlushConfig(l.cacheDir), nil)
			if err != nil {
				t.Fatalf("NewRestartSession: %v", err)
			}
			if _, err := s.HandleClientMessage(secTtyout("resumed")); err != nil {
				t.Errorf("ttyout: %v", err)
			}
			finish(t, s)

			if s.cacheFileName != l.journal {
				t.Errorf("journal = %s, want %s", s.cacheFileName, l.journal)
			}
			if got := readBytes(t, l.decoy); string(got) != "original" {
				t.Errorf("a file outside the cache directory was written: %q", got)
			}
			if got := readBytes(t, l.journal); !bytes.Contains(got, []byte("resumed")) {
				t.Errorf("resumed I/O is not in the session's own journal: %q", got)
			}
		})
	}
}

// Pins the refusals of NewRestartSession: a log_id that is not base64 or is too
// short, and a UUID with no journal. Without them a client could open a journal
// it does not hold the full ID of, or create one that has no AcceptMessage.
func TestRestartRefusesBadOrUnknownLogID(t *testing.T) {
	l := newRestartLayout(t)
	// A journal under the zero-padded form of a 15-byte ID, so that dropping the
	// length check would resume it rather than fail for lack of a file.
	padded := l.id
	padded[15] = 0
	writeJournal(t, filepath.Join(l.cacheDir, padded.String()+".log"), ioAccept())
	unknown := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	valid := restartMessage(l.id[:]).LogId

	tests := []struct {
		name, logID, want string
	}{
		{"empty", "", "invalid log_id"},
		{"15 bytes", restartMessage(l.id[:15]).LogId, "invalid log_id"},
		// Decodes to the whole UUID before the decoder hits the bad byte.
		{"trailing junk", valid + "!", "invalid log_id"},
		{"unknown UUID", restartMessage(unknown[:]).LogId, "no cached session"},
		{"unknown UUID with traversal", restartMessage(append(slices.Clone(unknown[:]), "/../../outside"...)).LogId, "no cached session"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewRestartSession(t.Context(), &pb.RestartMessage{LogId: tc.logID, ResumePoint: &pb.TimeSpec{}}, noFlushConfig(l.cacheDir), nil)
			if err == nil {
				finish(t, s)
				t.Fatalf("restart accepted log_id %q", tc.logID)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			requireGone(t, filepath.Join(l.cacheDir, unknown.String()+".log"))
		})
	}
}

// Pins the journal's name and modes. Journals hold unfiltered keystrokes,
// passwords included, and two sessions sharing one would interleave their
// records.
func TestJournalIsPrivateAndNamedByFullUUID(t *testing.T) {
	// With no umask, the modes on disk are exactly the ones the code asks for.
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })

	dir := filepath.Join(t.TempDir(), "cache")
	// The two IDs differ only in their last digit.
	ids := []uuid.UUID{
		uuid.MustParse("11111111-1111-4111-8111-111111111111"),
		uuid.MustParse("11111111-1111-4111-8111-111111111112"),
	}
	for _, id := range ids {
		s, err := NewSession(t.Context(), id, createTestAcceptMessage(), noFlushConfig(dir), nil)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		finish(t, s)
	}

	requireMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %04o, want %04o", path, got, want)
		}
	}
	requireMode(dir, 0o700)
	for _, id := range ids {
		path := filepath.Join(dir, id.String()+".log")
		requireMode(path, 0o600)
		if msgs := readCachedMessages(t, path); len(msgs) != 1 {
			t.Errorf("%s holds %d messages, want only its own AcceptMessage", path, len(msgs))
		}
	}
}

// refusal is an upstream that answers with error or abort, either to the Accept
// or to the Exit.
type refusal struct {
	name   string
	reply  *pb.ServerMessage
	atExit bool
}

func refusals() []refusal {
	errorReply := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "disk full"}}
	abortReply := &pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: "go away"}}
	return []refusal{
		{"error at accept", errorReply, false},
		{"abort at accept", abortReply, false},
		{"error at exit", errorReply, true},
		{"abort at exit", abortReply, true},
	}
}

func refusingUpstream(t *testing.T, r refusal, connections *atomic.Int32) string {
	t.Helper()
	return startAckServer(t, func(proc protocol.Processor) {
		connections.Add(1)
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			switch {
			case msg.GetAcceptMsg() != nil && r.atExit:
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "id"}})
			case msg.GetAcceptMsg() != nil, msg.GetExitMsg() != nil:
				_ = proc.WriteServerMessage(r.reply)
			}
		}
	})
}

// Pins that an upstream error or abort parks an orphaned journal as *.rejected
// with its bytes intact. Deleting it would let an upstream refusal erase the
// only copy of a privileged session.
func TestRefusedOrphanIsParkedIntact(t *testing.T) {
	for _, r := range refusals() {
		t.Run(r.name, func(t *testing.T) {
			var connections atomic.Int32
			path := writeCacheFile(t, ioAccept(), secTtyout("secret command"), exitMsg())
			before := readBytes(t, path)

			err := FlushOrphanedFile(t.Context(), path, durabilityConfig(refusingUpstream(t, r, &connections)))

			if err == nil || !strings.Contains(err.Error(), "upstream refused") {
				t.Fatalf("error = %v, want an upstream refusal", err)
			}
			if got := readBytes(t, path+RejectedSuffix); !bytes.Equal(got, before) {
				t.Errorf("parked journal differs from the original: %d bytes, want %d", len(got), len(before))
			}
			requireGone(t, path, path+FlushingSuffix)
		})
	}
}

// Pins the same for the flush loop of a live session, which has its own
// dead-letter branch: it must park the journal and stop retrying.
func TestRefusedLiveSessionIsParkedAndNotRetried(t *testing.T) {
	for _, r := range refusals() {
		t.Run(r.name, func(t *testing.T) {
			// Parallel because each session waits out its pre-connect splay.
			t.Parallel()
			var connections atomic.Int32
			cfg := durabilityConfig(refusingUpstream(t, r, &connections))
			cfg.RelayCacheDirectory = t.TempDir()
			// Bounded, so a session that retries a refusal ends and fails below.
			cfg.ReconnectAttempts = 2
			cfg.MaxReconnectInterval = time.Millisecond

			accept := createTestAcceptMessage()
			s, err := NewSession(t.Context(), uuid.NewV4(), accept, cfg, nil)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			for _, msg := range []*pb.ClientMessage{
				{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}},
				secTtyout("secret command"),
				exitMsg(),
			} {
				if _, err := s.HandleClientMessage(msg); err != nil {
					t.Errorf("HandleClientMessage: %v", err)
				}
			}
			finish(t, s)

			if msgs := readCachedMessages(t, s.cacheFileName+RejectedSuffix); len(msgs) != 3 {
				t.Errorf("parked journal holds %d messages, want Accept, ttyout, Exit", len(msgs))
			}
			requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix)
			if n := connections.Load(); n != 1 {
				t.Errorf("upstream saw %d connections, want 1", n)
			}
		})
	}
}

// Pins that an upstream which closes before the final commit_point leaves the
// orphan under its retryable name. Retiring it, or stranding it as *.flushing,
// would lose a session the upstream may not have stored.
func TestOrphanStaysQueuedWhenUpstreamClosesBeforeCommit(t *testing.T) {
	addr := startAckServer(t, func(proc protocol.Processor) {
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			if msg.GetAcceptMsg() != nil {
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "id"}})
			}
			if msg.GetExitMsg() != nil {
				return
			}
		}
	})
	path := writeCacheFile(t, ioAccept(), exitMsg())
	before := readBytes(t, path)

	err := FlushOrphanedFile(t.Context(), path, durabilityConfig(addr))

	if err == nil || !strings.Contains(err.Error(), "before acknowledging") {
		t.Fatalf("error = %v, want the premature-close failure", err)
	}
	if got := readBytes(t, path); !bytes.Equal(got, before) {
		t.Error("journal was altered by a failed flush")
	}
	requireGone(t, path+FlushingSuffix, path+RejectedSuffix, path+IncompleteSuffix, path+DeliveredSuffix)
}

// Pins that an I/O journal with a torn last record is parked as *.incomplete.
// Treating it as delivered would delete the only copy of an interrupted
// session.
func TestTornIOJournalIsParkedIncomplete(t *testing.T) {
	addr := startAckServer(t, func(proc protocol.Processor) {
		var elapsed time.Duration
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			if msg.GetAcceptMsg() != nil {
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "id"}})
			}
			if err := ackIO(proc, msg, &elapsed); err != nil {
				return
			}
		}
	})
	path := writeCacheFile(t, ioAccept(), secTtyout("output"))
	// A header promising 100 bytes, followed by three.
	torn := append(binary.BigEndian.AppendUint32(readBytes(t, path), 100), "abc"...)
	if err := os.WriteFile(path, torn, 0o600); err != nil {
		t.Fatalf("write torn journal: %v", err)
	}

	if err := flushCache(t, path, durabilityConfig(addr)); err != nil {
		t.Fatalf("flushFile: %v", err)
	}
	if got := readBytes(t, path+IncompleteSuffix); !bytes.Equal(got, torn) {
		t.Errorf("parked journal differs from the original: %d bytes, want %d", len(got), len(torn))
	}
	requireGone(t, path, path+DeliveredSuffix)
}

// blockingFile holds a journal write until the test releases it.
type blockingFile struct {
	journalFile
	entered, release chan struct{}
}

func (f *blockingFile) Write(p []byte) (int, error) {
	close(f.entered)
	<-f.release
	return f.journalFile.Write(p)
}

// Pins that Close waits for a message already being journalled, and that later
// messages are refused. Without either, a disconnect racing a message closes the
// file under the append.
func TestCloseWaitsForInFlightAppend(t *testing.T) {
	s := newJournalSession(t)
	f := &blockingFile{entered: make(chan struct{}), release: make(chan struct{})}
	wrapJournal(s, func(real journalFile) journalFile {
		f.journalFile = real
		return f
	})

	sent := make(chan error, 1)
	go func() {
		_, err := s.HandleClientMessage(secTtyout("in flight"))
		sent <- err
	}()
	select {
	case <-f.entered:
	case <-time.After(secWait):
		t.Fatal("sender never reached the journal write")
	}

	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	// Gives an unguarded Close the chance to close the file under the sender.
	select {
	case <-closed:
		t.Error("Close returned while an append was in progress")
	case <-time.After(50 * time.Millisecond):
	}

	close(f.release)
	if err := <-sent; err != nil {
		t.Errorf("in-flight message failed: %v", err)
	}
	if err := <-closed; err != nil {
		t.Errorf("Close: %v", err)
	}
	if got := len(wholeRecords(t, s.cacheFileName)); got != 2 {
		t.Errorf("journal holds %d records, want accept and the in-flight message", got)
	}

	if _, err := s.HandleClientMessage(secTtyout("late")); err == nil || err.Error() != "relay session closed" {
		t.Errorf("message after Close: error = %v, want relay session closed", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// Pins which files orphan recovery replays: *.log and interrupted *.log.flushing.
// Picking up a parked or delivered journal would resend a refused session
// forever or duplicate a delivered one.
func TestScanOrphansSkipsParkedAndDeliveredJournals(t *testing.T) {
	dir := t.TempDir()
	parked := []string{
		"c.log" + RejectedSuffix,
		"d.log" + IncompleteSuffix,
		"e.log" + DeliveredSuffix,
		"f.log" + FlushingSuffix + DeliveredSuffix,
	}
	for _, name := range append([]string{"a.log", "b.log" + FlushingSuffix}, parked...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	files, err := ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir})
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}

	slices.Sort(files)
	if want := []string{filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")}; !slices.Equal(files, want) {
		t.Errorf("ScanOrphans = %v, want %v", files, want)
	}
	for _, name := range parked {
		if got := readBytes(t, filepath.Join(dir, name)); string(got) != name {
			t.Errorf("%s was altered", name)
		}
	}
}
