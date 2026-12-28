package storage

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// Two UUIDs that agree in the 24 bits the fan-out is built from and differ
// everywhere else.
var (
	prefixTwinA = uuid.MustParse("6bca0f12-0000-4000-8000-000000000001")
	prefixTwinB = uuid.MustParse("6bca0f99-ffff-4fff-bfff-ffffffffffff")
)

const firstTranscript = "rm -rf /important\n"

// recordIO records a complete I/O session with one line of output.
func recordIO(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID, output string) *Session {
	t.Helper()
	s, err := NewSession(id, createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewSession(%s): %v", id, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	mustHandle(t, s, acceptClientMsg())
	mustHandle(t, s, ttyoutMsg(output))
	mustHandle(t, s, exitClientMsg())
	return s
}

func recordEvent(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) *EventSession {
	t.Helper()
	s, err := NewEventSession(id, createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewEventSession(%s): %v", id, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// assertUnchanged fails unless every file of dir is as it was in before.
func assertUnchanged(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	if after := snapshotDir(t, dir); !maps.Equal(before, after) {
		t.Errorf("session %s changed:\nbefore: %q\nafter:  %q", dir, before, after)
	}
}

func TestUUIDLayoutSessionsSharingAPrefixKeepTheirOwnRecords(t *testing.T) {
	t.Parallel()

	io := func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
		return recordIO(t, cfg, id, firstTranscript).sessionDir
	}
	event := func(t *testing.T, cfg *config.LocalStorageConfig, id uuid.UUID) string {
		return recordEvent(t, cfg, id).sessionDir
	}

	tests := []struct {
		name          string
		first, second func(*testing.T, *config.LocalStorageConfig, uuid.UUID) string
	}{
		{"io then io", io, io},
		{"io then event", io, event},
		{"event then io", event, io},
		{"event then event", event, event},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())

			firstDir := tc.first(t, cfg, prefixTwinA)
			before := snapshotDir(t, firstDir)
			secondDir := tc.second(t, cfg, prefixTwinB)

			if firstDir == secondDir {
				t.Fatalf("both sessions were filed in %s", firstDir)
			}
			assertUnchanged(t, firstDir, before)
			if got := mustRead(t, filepath.Join(secondDir, fileUUID)); got != prefixTwinB.String()+"\n" {
				t.Errorf("second session's uuid file = %q", got)
			}
		})
	}
}

// Half-configured templates fall back to the UUID layout, so they need the same
// protection as an empty configuration.
func TestUUIDLayoutAppliesWhenEitherTemplateIsMissing(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, iologDir, iologFile string }{
		{"neither", "", ""},
		{"only iolog_dir", "%{LIVEDIR}/fixed", ""},
		{"only iolog_file", "", "fixed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			cfg.IologDir, cfg.IologFile = tc.iologDir, tc.iologFile

			s := recordIO(t, cfg, prefixTwinA, firstTranscript)
			if want := UUIDHierarchyPath(cfg.LogDirectory, prefixTwinA); s.sessionDir != want {
				t.Fatalf("session directory = %s, want %s", s.sessionDir, want)
			}
			if _, err := NewSession(prefixTwinA, createTestAcceptMessage(), cfg); !errors.Is(err, fs.ErrExist) {
				t.Errorf("re-using the directory: err = %v, want fs.ErrExist", err)
			}
		})
	}
}

func TestUUIDLayoutNeverReusesADirectory(t *testing.T) {
	t.Parallel()

	newIO := func(cfg *config.LocalStorageConfig) error {
		s, err := NewSession(prefixTwinA, createTestAcceptMessage(), cfg)
		if err == nil {
			_ = s.Close()
		}
		return err
	}
	newEvent := func(cfg *config.LocalStorageConfig) error {
		s, err := NewEventSession(prefixTwinA, createTestAcceptMessage(), cfg)
		if err == nil {
			_ = s.Close()
		}
		return err
	}

	for name, open := range map[string]func(*config.LocalStorageConfig) error{"io": newIO, "event": newEvent} {
		t.Run(name+" over a completed session", func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			dir := recordIO(t, cfg, prefixTwinA, firstTranscript).sessionDir
			before := snapshotDir(t, dir)

			if err := open(cfg); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("err = %v, want fs.ErrExist", err)
			}
			assertUnchanged(t, dir, before)
		})

		t.Run(name+" over an empty directory", func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			if err := os.MkdirAll(UUIDHierarchyPath(cfg.LogDirectory, prefixTwinA), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := open(cfg); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("err = %v, want fs.ErrExist", err)
			}
		})

		t.Run(name+" through a planted symlink", func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			target := t.TempDir()
			leaf := UUIDHierarchyPath(cfg.LogDirectory, prefixTwinA)
			if err := os.MkdirAll(filepath.Dir(leaf), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, leaf); err != nil {
				t.Fatal(err)
			}
			if err := open(cfg); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("err = %v, want fs.ErrExist", err)
			}
			if entries := snapshotDir(t, target); len(entries) != 0 {
				t.Errorf("wrote through the symlink: %q", entries)
			}
		})
	}
}

func TestUUIDLayoutConcurrentCreationHasOneWinnerPerDirectory(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())

	const racers = 16
	start := make(chan struct{})
	results := make(chan error, racers)
	for range racers {
		go func() {
			<-start
			s, err := NewSession(prefixTwinA, createTestAcceptMessage(), cfg)
			if err == nil {
				err = s.Close()
			}
			results <- err
		}()
	}
	close(start)

	winners := 0
	for range racers {
		err := <-results
		switch {
		case err == nil:
			winners++
		case !errors.Is(err, fs.ErrExist):
			t.Errorf("loser failed with %v, want fs.ErrExist", err)
		}
	}
	if winners != 1 {
		t.Errorf("%d sessions were given the same directory, want exactly 1", winners)
	}
}

// legacyConfig files a session exactly where the three-level UUID layout put
// prefixTwinA: logdir/6b/ca/0f.
func legacyConfig(logDir string) *config.LocalStorageConfig {
	cfg := securityConfig(logDir)
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/6b/ca", "0f"
	return cfg
}

func TestThreeLevelSessionStaysRestartable(t *testing.T) {
	t.Parallel()
	logDir := t.TempDir()

	old, err := NewSession(prefixTwinA, createTestAcceptMessage(), legacyConfig(logDir))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	mustHandle(t, old, acceptClientMsg())
	mustHandle(t, old, ttyoutMsg("before "))
	if err := old.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	restarted, err := NewRestartSession(t.Context(), &pb.RestartMessage{
		LogId:       generateLogID(prefixTwinA, "6b/ca/0f"),
		ResumePoint: &pb.TimeSpec{TvSec: 1},
	}, securityConfig(logDir))
	if err != nil {
		t.Fatalf("restart of a three-level session: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	mustHandle(t, restarted, ttyoutMsg("after"))

	if got := mustRead(t, filepath.Join(logDir, "6b", "ca", "0f", "ttyout")); got != "before after" {
		t.Errorf("ttyout = %q, want %q", got, "before after")
	}
}

func TestUUIDLayoutLogIDNamesTheDirectoryAndRestarts(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())

	s, err := NewSession(prefixTwinA, createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	mustHandle(t, s, acceptClientMsg())
	mustHandle(t, s, ttyoutMsg("before "))
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertLogIDMatchesDir(t, s.LogID(), cfg.LogDirectory, s.sessionDir)

	restarted, err := NewRestartSession(t.Context(), &pb.RestartMessage{LogId: s.LogID(), ResumePoint: &pb.TimeSpec{TvSec: 1}}, cfg)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	mustHandle(t, restarted, ttyoutMsg("after"))
	if got := mustRead(t, filepath.Join(s.sessionDir, "ttyout")); got != "before after" {
		t.Errorf("ttyout = %q, want %q", got, "before after")
	}
}

// Every kind of record the three-level layout left at aa/bb/cc must stay
// self-contained: a new session goes beside it, never inside it.
func TestUUIDLayoutDoesNotNestInsideAThreeLevelRecord(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files []string
	}{
		{"I/O session", []string{fileUUID, fileLog, fileLogJSON, fileTiming}},
		{"event-only session", []string{fileUUID, fileLogJSON}},
		{"reject record", []string{fileLogJSON}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			legacy := filepath.Join(cfg.LogDirectory, "6b", "ca", "0f")
			if err := os.MkdirAll(legacy, 0o750); err != nil {
				t.Fatal(err)
			}
			for _, name := range tc.files {
				if err := os.WriteFile(filepath.Join(legacy, name), []byte("old "+name+"\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotDir(t, legacy)

			s := recordIO(t, cfg, prefixTwinB, "new output")
			if want := filepath.Join(cfg.LogDirectory, "6b", "ca", prefixTwinB.String()); s.sessionDir != want {
				t.Errorf("session directory = %s, want %s", s.sessionDir, want)
			}
			assertLogIDMatchesDir(t, s.LogID(), cfg.LogDirectory, s.sessionDir)
			assertUnchanged(t, legacy, before)

			event := recordEvent(t, cfg, prefixTwinA)
			if filepath.Dir(event.sessionDir) != filepath.Dir(legacy) {
				t.Errorf("event session directory = %s, want a sibling of %s", event.sessionDir, legacy)
			}
		})
	}
}

// sudoreplay is the consumer of this tree: it has to find and replay sessions in
// the UUID layout, including beside a session from the three-level one.
func TestUUIDLayoutIsReadableBySudoreplay(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	logDir := t.TempDir()
	cfg := securityConfig(logDir)

	old := recordIO(t, legacyConfig(logDir), prefixTwinA, "OLD-LAYOUT-OUTPUT\n")
	beside := recordIO(t, cfg, prefixTwinB, "BESIDE-OLD-OUTPUT\n")
	fresh := recordIO(t, cfg, uuid.MustParse("01234567-89ab-4cde-8f01-23456789abcd"), "NEW-LAYOUT-OUTPUT\n")

	run := func(args ...string) string {
		t.Helper()
		var stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), sudoreplay, append([]string{"-d", logDir}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("sudoreplay %q: %v\n%s", args, err, stderr.String())
		}
		return string(out)
	}

	listing := run("-l")
	relative := func(s *Session) string {
		t.Helper()
		rel, err := filepath.Rel(logDir, s.sessionDir)
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	for output, id := range map[string]string{
		// sudoreplay prints a three-level XX/XX/XX directory as a 6-character ID.
		"OLD-LAYOUT-OUTPUT": strings.ReplaceAll(relative(old), "/", ""),
		"BESIDE-OLD-OUTPUT": relative(beside),
		"NEW-LAYOUT-OUTPUT": relative(fresh),
	} {
		if !strings.Contains(listing, "TSID="+id+" ;") {
			t.Errorf("sudoreplay -l does not list %s:\n%s", id, listing)
		}
		if replay := run("-n", "-m", "0.001", id); !strings.Contains(replay, output) {
			t.Errorf("replay of %s = %q, want it to contain %q", id, replay, output)
		}
	}
}
