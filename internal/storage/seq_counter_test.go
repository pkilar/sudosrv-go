// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/seq_counter_test.go
package storage

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"uuid"

	"sudosrv/internal/config"
)

// seqConfig is a configuration whose sessions are numbered below
// log_directory/s.
func seqConfig(t *testing.T) *config.LocalStorageConfig {
	t.Helper()
	cfg := eventTestConfig(t)
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/s", "%{seq}"
	return cfg
}

func writeSeq(t *testing.T, cfg *config.LocalStorageConfig, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(cfg.LogDirectory, "seq"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newSessionDir starts a session and returns its directory relative to
// log_directory.
func newSessionDir(t *testing.T, cfg *config.LocalStorageConfig) string {
	t.Helper()
	s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rel, err := filepath.Rel(cfg.LogDirectory, s.sessionDir)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

func TestMalformedSequenceFileStopsNumberedSessions(t *testing.T) {
	for name, content := range map[string]string{
		"empty":                  "",
		"short":                  "0000",
		"short with newline":     "00001\n",
		"single digit":           "1\n",
		"overlong":               "0000001\n",
		"much longer":            strings.Repeat("0", 4096),
		"second line":            "000001\n\n",
		"trailing bytes":         "000001\nX",
		"trailing space":         "000001 ",
		"leading space":          " 00001\n",
		"sign":                   "-00001\n",
		"not base36":             "??????\n",
		"zero filled":            "\x00\x00\x00\x00\x00\x00\x00",
		"binary zero":            "\x00\x00\x00\x00",
		"binary out of range":    "\xff\x00\x00\x01",
		"binary of three bytes":  "\x00\x00\x05",
		"binary of eight bytes":  "\x00\x00\x00\x05\x00\x00\x00\x00",
		"binary of wider number": "\x00\x00\x00\x00\x05",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := seqConfig(t)
			writeSeq(t, cfg, content)

			s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err == nil {
				_ = s.Close()
			}
			wantErrContaining(t, err, "unrecognized sequence file content")
			e, err := NewEventSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err == nil {
				_ = e.Close()
			}
			wantErrContaining(t, err, "unrecognized sequence file content")

			if got := mustRead(t, filepath.Join(cfg.LogDirectory, "seq")); got != content {
				t.Errorf("seq file rewritten to %q", got)
			}
			if _, err := os.Stat(filepath.Join(cfg.LogDirectory, "s")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a session directory was created: %v", err)
			}
		})
	}
}

func TestSequenceFileContinuesWhereItStopped(t *testing.T) {
	legacy := func(v uint32) string { return string(binary.BigEndian.AppendUint32(nil, v)) }
	for name, tc := range map[string]struct{ content, want string }{
		"written by C":                    {"00000Z\n", "00/00/10"},
		"without the newline":             {"00000Z", "00/00/10"},
		"lower case":                      {"00000z\n", "00/00/10"},
		"zero":                            {"000000\n", "00/00/01"},
		"binary that reads as a digit 0":  {legacy('0'), "00/00/1D"},
		"binary that reads as a digit z":  {legacy('z'), "00/00/3F"},
		"binary ending in a newline byte": {legacy('\n'), "00/00/0B"},
		"binary past two bytes":           {legacy(1 << 16), "00/1E/KH"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := seqConfig(t)
			writeSeq(t, cfg, tc.content)
			if got, want := newSessionDir(t, cfg), filepath.Join("s", tc.want); got != want {
				t.Errorf("session directory = %s, want %s", got, want)
			}
		})
	}
}

// snapshotEntries maps every file below dir to its content, and every other entry
// to its type.
func snapshotEntries(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			tree[path] = mustRead(t, path)
		} else {
			tree[path] = d.Type().String()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func assertEntriesUnchanged(t *testing.T, before map[string]string, dir string) {
	t.Helper()
	after := snapshotEntries(t, dir)
	for path, content := range before {
		if after[path] != content {
			t.Errorf("%s changed from %q to %q", path, content, after[path])
		}
	}
	if len(after) != len(before) {
		t.Errorf("%s holds %d entries, had %d", dir, len(after), len(before))
	}
}

func TestTakenSessionDirectoryIsNeverWrittenInto(t *testing.T) {
	for name, start := range map[string]func(t *testing.T, cfg *config.LocalStorageConfig) string{
		"I/O session": newSessionDir,
		"event session": func(t *testing.T, cfg *config.LocalStorageConfig) string {
			t.Helper()
			s, err := NewEventSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err != nil {
				t.Fatalf("NewEventSession: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			rel, err := filepath.Rel(cfg.LogDirectory, s.sessionDir)
			if err != nil {
				t.Fatal(err)
			}
			return rel
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := seqConfig(t)
			recorded := recordIO(t, cfg, uuid.NewV4(), "FIRST-SESSION\n") // 00/00/01
			numbered := filepath.Join(cfg.LogDirectory, "s", "00", "00")
			elsewhere := t.TempDir()
			if err := os.Mkdir(filepath.Join(numbered, "02"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, filepath.Join(numbered, "03")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(numbered, "04"), []byte("a file"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshotEntries(t, filepath.Join(cfg.LogDirectory, "s"))
			// The counter is back at the start, as after a lost or restored seq
			// file.
			writeSeq(t, cfg, "000000\n")

			if got, want := start(t, cfg), filepath.Join("s", "00", "00", "05"); got != want {
				t.Errorf("session directory = %s, want %s", got, want)
			}
			if got := mustRead(t, filepath.Join(recorded.sessionDir, "ttyout")); got != "FIRST-SESSION\n" {
				t.Errorf("first session's ttyout = %q", got)
			}
			if err := os.RemoveAll(filepath.Join(numbered, "05")); err != nil {
				t.Fatal(err)
			}
			assertEntriesUnchanged(t, before, filepath.Join(cfg.LogDirectory, "s"))
			assertEntriesUnchanged(t, map[string]string{elsewhere: fs.ModeDir.String()}, elsewhere)
		})
	}
}

// The number need not name the last component for the directory to be one
// session's own.
func TestTakenSessionDirectoryBelowANumberedOne(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/s/%{seq}", "log.d"
	first := newSessionDir(t, cfg)
	writeSeq(t, cfg, "000000\n")
	second := newSessionDir(t, cfg)
	if want := filepath.Join("s", "00", "00", "02", "log.d"); second != want || first == second {
		t.Errorf("sessions filed at %s and %s, want the second at %s", first, second, want)
	}
}

func TestSearchForAnUnusedSessionDirectoryIsBounded(t *testing.T) {
	cfg := seqConfig(t)
	parent := filepath.Join(cfg.LogDirectory, "s", "00")
	const base36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for n := 1; n <= newSessionDirAttempts; n++ {
		name := strings.ToUpper(strconv.FormatInt(int64(n), 36))
		name = strings.Repeat(base36[:1], 4-len(name)) + name
		if err := os.MkdirAll(filepath.Join(parent, name[:2], name[2:]), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err == nil {
		_ = s.Close()
	}
	wantErrContaining(t, err, "no unused session directory")
	// The counter kept what it drew, so the next session gets past them.
	newSessionDir(t, cfg)
}

func TestConcurrentSessionsGetDirectoriesOfTheirOwn(t *testing.T) {
	cfg := seqConfig(t)
	// Numbers ahead of the counter that are taken already.
	for _, leaf := range []string{"02", "05"} {
		if err := os.MkdirAll(filepath.Join(cfg.LogDirectory, "s", "00", "00", leaf), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const sessions = 32
	dirs := make([]string, sessions)
	var wg sync.WaitGroup
	for i := range sessions {
		wg.Go(func() {
			s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err != nil {
				t.Errorf("NewSession: %v", err)
				return
			}
			dirs[i] = s.sessionDir
			if err := s.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
	wg.Wait()

	seen := map[string]bool{
		filepath.Join(cfg.LogDirectory, "s", "00", "00", "02"): true,
		filepath.Join(cfg.LogDirectory, "s", "00", "00", "05"): true,
	}
	for _, dir := range dirs {
		if seen[dir] {
			t.Errorf("directory %s used twice", dir)
		}
		seen[dir] = true
	}
}

func TestSequenceFileThatIsNotARegularFileIsRefused(t *testing.T) {
	for name, plant := range map[string]func(path, outside string) error{
		"symlink to a file": func(path, outside string) error {
			if err := os.WriteFile(outside, []byte("000005\n"), 0o600); err != nil {
				return err
			}
			return os.Symlink(outside, path)
		},
		"dangling symlink": func(path, outside string) error { return os.Symlink(outside, path) },
		"directory":        func(path, _ string) error { return os.Mkdir(path, 0o700) },
		"fifo":             func(path, _ string) error { return syscall.Mkfifo(path, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := seqConfig(t)
			outsideDir := t.TempDir()
			outside := filepath.Join(outsideDir, "outside")
			if err := plant(filepath.Join(cfg.LogDirectory, "seq"), outside); err != nil {
				t.Fatal(err)
			}
			before := snapshotEntries(t, outsideDir)

			s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err == nil {
				_ = s.Close()
				t.Error("NewSession succeeded")
			}
			assertEntriesUnchanged(t, before, outsideDir)
		})
	}
}

// A template without %{seq} has no use for the counter, so its state must not
// matter.
func TestSequenceFileIsUntouchedByAnUnnumberedTemplate(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/s", "%%{seq}-%{user}"
	newSessionDir(t, cfg)
	if _, err := os.Lstat(filepath.Join(cfg.LogDirectory, "seq")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("seq file created: %v", err)
	}
	writeSeq(t, cfg, "damaged")
	newSessionDir(t, cfg)
}
