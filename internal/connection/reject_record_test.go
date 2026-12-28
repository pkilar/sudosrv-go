// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func rejectFor(reason string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000000},
		Reason:     reason,
		InfoMsgs: []*pb.InfoMessage{
			{Key: "submituser", Value: &pb.InfoMessage_Strval{Strval: "mallory"}},
			{Key: "submithost", Value: &pb.InfoMessage_Strval{Strval: "web01"}},
			{Key: "runuser", Value: &pb.InfoMessage_Strval{Strval: "root"}},
			{Key: "command", Value: &pb.InfoMessage_Strval{Strval: "/bin/sh"}},
			{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"/bin/sh"}}}},
		},
	}}}
}

func localRejectConfig(dir string) *config.Config {
	return &config.Config{
		Server:       config.ServerConfig{Mode: "local"},
		LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologMode: 0o600},
	}
}

// numberedID returns the same UUID every time for a given n, and a different
// directory for every n: the hierarchy is built from the first three bytes.
func numberedID(n uint32) uuid.UUID {
	id := uuid.UUID{6: 0x40, 8: 0x80}
	id[0], id[1], id[2] = byte(n>>16), byte(n>>8), byte(n)
	return id
}

// sequenceOf returns the given UUIDs in order, then random ones.
func sequenceOf(ids ...uuid.UUID) func() uuid.UUID {
	var next atomic.Int64
	return func() uuid.UUID {
		if i := int(next.Add(1)) - 1; i < len(ids) {
			return ids[i]
		}
		return uuid.NewV4()
	}
}

// recordReasons maps every log.json below dir to the reason it records.
func recordReasons(t *testing.T, dir string) map[string]string {
	t.Helper()
	records := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "log.json" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var record struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(data, &record); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		records[path] = record.Reason
		return nil
	})
	if err != nil {
		t.Fatalf("reading records: %v", err)
	}
	return records
}

// TestConcurrentRejectsAllSurvive makes all connections ask for the same
// directory name first, so all but one of them collide with a record written by
// another connection. Every reject must still end up on disk.
func TestConcurrentRejectsAllSurvive(t *testing.T) {
	const writers, perWriter = 8, 50

	dir := t.TempDir()
	cfg := localRejectConfig(dir)
	var wg sync.WaitGroup
	for c := range writers {
		wg.Go(func() {
			for i := range perWriter {
				// A connection carries one reject.
				h := NewHandler(&mockConnForRuncwd{}, cfg)
				// The second ID is this reject's own, so losing the first
				// cannot use up the attempts however the writers are scheduled.
				h.newRecordID = sequenceOf(numberedID(uint32(i)), numberedID(uint32((c+1)*perWriter+i)))
				msg := rejectFor(fmt.Sprintf("reject %d/%d", c, i))
				if _, err := h.processMessage(msg); err != nil {
					t.Errorf("reject %d/%d: %v", c, i, err)
					return
				}
			}
		})
	}
	wg.Wait()

	records := recordReasons(t, dir)
	if len(records) != writers*perWriter {
		t.Fatalf("%d records on disk, want %d", len(records), writers*perWriter)
	}
	seen := make(map[string]bool, len(records))
	for path, reason := range records {
		if seen[reason] {
			t.Errorf("%s repeats %q", path, reason)
		}
		seen[reason] = true
	}
}

// TestRejectNeverWritesIntoAnExistingDirectory occupies the first directory a
// reject would choose, in every way it can be occupied.
func TestRejectNeverWritesIntoAnExistingDirectory(t *testing.T) {
	const earlier = `{"reason":"an earlier record"}`
	mustWrite := func(t *testing.T, path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(earlier), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	// Each occupy fills leaf and returns the file that must not change.
	tests := []struct {
		name   string
		occupy func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string
	}{
		{"accepted session", func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
			session, err := storage.NewEventSession(id, acceptFrom("alice", false).GetAcceptMsg(), cfg)
			if err != nil {
				t.Fatalf("NewEventSession: %v", err)
			}
			if err := session.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			return filepath.Join(storage.UUIDHierarchyPath(cfg.LogDirectory, id), "log.json")
		}},
		{"earlier record", func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
			leaf := storage.UUIDHierarchyPath(cfg.LogDirectory, id)
			if err := os.MkdirAll(leaf, 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			mustWrite(t, filepath.Join(leaf, "log.json"))
			return filepath.Join(leaf, "log.json")
		}},
		{"symlink to another directory", func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
			elsewhere := t.TempDir()
			mustWrite(t, filepath.Join(elsewhere, "log.json"))
			leaf := storage.UUIDHierarchyPath(cfg.LogDirectory, id)
			if err := os.MkdirAll(filepath.Dir(leaf), 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := os.Symlink(elsewhere, leaf); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
			return filepath.Join(elsewhere, "log.json")
		}},
		{"regular file", func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
			leaf := storage.UUIDHierarchyPath(cfg.LogDirectory, id)
			if err := os.MkdirAll(filepath.Dir(leaf), 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			mustWrite(t, leaf)
			return leaf
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := localRejectConfig(dir)
			taken := uuid.NewV4()
			protected := tc.occupy(t, &cfg.LocalStorage, taken)
			want, err := os.ReadFile(protected)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}

			h := NewHandler(&mockConnForRuncwd{}, cfg)
			h.newRecordID = sequenceOf(taken)
			if _, err := h.processMessage(rejectFor("the new one")); err != nil {
				t.Fatalf("processMessage: %v", err)
			}

			got, err := os.ReadFile(protected)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if string(got) != string(want) {
				t.Errorf("%s changed:\n%s\nwas:\n%s", protected, got, want)
			}
			stored := 0
			for _, reason := range recordReasons(t, dir) {
				if reason == "the new one" {
					stored++
				}
			}
			if stored != 1 {
				t.Errorf("new reject stored %d times, want once", stored)
			}
		})
	}
}

// expectRejectRefused sends a reject to a real Handler and requires the client
// to be told it was not recorded.
func expectRejectRefused(t *testing.T, cfg *config.Config, prepare func(*Handler)) {
	t.Helper()
	errorsBefore := metrics.Global.GetMessageErrors()
	lh := startHandler(t, cfg, prepare)

	lh.send(t, rejectFor("must not vanish"))
	if got, want := lh.reply(t).GetError(), "error logging reject event"; got != want {
		t.Errorf("error reply = %q, want %q", got, want)
	}
	lh.expectClosed(t)
	lh.expectReturned(t)

	if got := metrics.Global.GetMessageErrors() - errorsBefore; got != 1 {
		t.Errorf("message_errors moved by %d, want 1", got)
	}
}

func TestRejectThatCannotBeStoredIsReported(t *testing.T) {
	t.Run("log directory is not a directory", func(t *testing.T) {
		expectRejectRefused(t, localRejectConfig(fileAsDirectory(t)), nil)
	})

	t.Run("record directory cannot be created", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		dir := t.TempDir()
		id := uuid.NewV4()
		parent := filepath.Dir(storage.UUIDHierarchyPath(dir, id))
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Chmod(parent, 0o500); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

		expectRejectRefused(t, localRejectConfig(dir), func(h *Handler) { h.newRecordID = sequenceOf(id) })
	})

	t.Run("every attempted directory is taken", func(t *testing.T) {
		dir := t.TempDir()
		id := uuid.NewV4()
		leaf := storage.UUIDHierarchyPath(dir, id)
		if err := os.MkdirAll(leaf, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		existing := filepath.Join(leaf, "log.json")
		if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		var attempts atomic.Int64

		expectRejectRefused(t, localRejectConfig(dir), func(h *Handler) {
			h.newRecordID = func() uuid.UUID { attempts.Add(1); return id }
		})

		if got := attempts.Load(); got != recordDirAttempts {
			t.Errorf("tried %d directories, want %d", got, recordDirAttempts)
		}
		if data, err := os.ReadFile(existing); err != nil || string(data) != "keep me" {
			t.Errorf("existing record = %q, %v; want it untouched", data, err)
		}
	})

	// A file size limit of zero lets log.json be created and then fails the
	// write, as a full disk does. The limit covers the whole process, so it is
	// set in a child: here it would fail the writes of every other test, and of
	// the test runner's own log, for as long as it is in force.
	t.Run("record cannot be written", func(t *testing.T) {
		const inChild = "SUDOSRV_TEST_REJECT_FSIZE"
		if os.Getenv(inChild) == "" {
			const name = "TestRejectThatCannotBeStoredIsReported/record_cannot_be_written"
			cmd := exec.CommandContext(t.Context(), os.Args[0],
				"-test.run=^TestRejectThatCannotBeStoredIsReported$/^record_cannot_be_written$", "-test.v")
			cmd.Env = append(os.Environ(), inChild+"=1")
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("--- PASS: "+name)) {
				t.Fatalf("child process: %v\n%s", err, out)
			}
			return
		}

		var previous syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &previous); err != nil {
			t.Fatalf("Getrlimit: %v", err)
		}
		signal.Ignore(syscall.SIGXFSZ)
		t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
		h := NewHandler(&mockConnForRuncwd{}, localRejectConfig(t.TempDir()))

		limit := previous
		limit.Cur = 0
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatalf("Setrlimit: %v", err)
		}
		_, err := h.processMessage(rejectFor("disk full"))
		if restoreErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &previous); restoreErr != nil {
			t.Fatalf("restoring RLIMIT_FSIZE: %v", restoreErr)
		}

		if !errors.Is(err, errRejectNotStored) || !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("processMessage error = %v, want errRejectNotStored caused by EFBIG", err)
		}
	})
}

// Relay mode stores no reject record, so a broken local log directory is not
// its problem.
func TestRelayModeRejectWritesNoRecord(t *testing.T) {
	cfg := relayConfig(t.TempDir(), false)
	cfg.LocalStorage.LogDirectory = fileAsDirectory(t)
	h := NewHandler(&mockConnForRuncwd{}, cfg)
	if _, err := h.processMessage(rejectFor("relayed")); err != nil {
		t.Fatalf("processMessage: %v", err)
	}
}

func TestRejectRecordUsesConfiguredModes(t *testing.T) {
	// The modes are applied at creation, so take the umask out of the picture.
	previous := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(previous) })

	tests := []struct {
		iologMode         uint32
		wantFile, wantDir os.FileMode
	}{
		{0o600, 0o600, 0o700},
		{0o640, 0o640, 0o750},
		{0o660, 0o660, 0o770},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%#o", tc.iologMode), func(t *testing.T) {
			dir := t.TempDir()
			cfg := localRejectConfig(dir)
			cfg.LocalStorage.IologMode = tc.iologMode
			h := NewHandler(&mockConnForRuncwd{}, cfg)
			if _, err := h.processMessage(rejectFor("modes")); err != nil {
				t.Fatalf("processMessage: %v", err)
			}

			records := recordReasons(t, dir)
			if len(records) != 1 {
				t.Fatalf("records = %v, want one", records)
			}
			for path := range records {
				checkMode(t, path, tc.wantFile)
				for d := filepath.Dir(path); d != dir; d = filepath.Dir(d) {
					checkMode(t, d, tc.wantDir)
				}
			}
		})
	}
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %#o, want %#o", path, got, want)
	}
}
