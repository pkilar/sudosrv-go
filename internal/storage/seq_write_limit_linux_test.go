package storage

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"uuid"
)

// A new sequence file that cannot be written must not be left empty: an empty
// one is refused from then on, long after the disk has space again.
func TestFailedFirstSequenceWriteLeavesNoFile(t *testing.T) {
	const childEnv = "SUDOSRV_SEQ_LIMIT_CHILD"
	if os.Getenv(childEnv) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}

	cfg := seqConfig(t)
	restore := limitFileSize(t, 0)
	s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	restore()
	if err == nil {
		_ = s.Close()
	}
	if !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("NewSession = %v, want EFBIG", err)
	}
	if _, err := os.Lstat(filepath.Join(cfg.LogDirectory, "seq")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("seq file left behind: %v", err)
	}
	requireNoTemporarySequenceFiles(t, cfg.LogDirectory)
	if got, want := newSessionDir(t, cfg), filepath.Join("s", "00", "00", "01"); got != want {
		t.Errorf("session directory = %s, want %s", got, want)
	}
}
