package storage

import (
	"os"
	"path/filepath"
	"testing"

	"uuid"
)

// A read-only file left by an earlier session is made writable to be reused.
// It must then have the configured mode, not the old one with a write bit
// added: 0444 would otherwise stay readable by everyone.
func TestReusedReadOnlyFilesGetTheConfiguredMode(t *testing.T) {
	cfg, sessionDir := fixedPathConfig(t)
	names := []string{fileTiming, "ttyin", "ttyout"}
	plantCompletedSession(t, sessionDir, "uuid", "log", "log.json", fileTiming, "ttyin", "ttyout")
	for _, name := range names {
		if err := os.Chmod(filepath.Join(sessionDir, name), 0o444); err != nil {
			t.Fatal(err)
		}
	}

	session, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer func() { _ = session.Close() }()
	send(t, session, acceptClientMsg())
	send(t, session, ioMsg("ttyin", 1, "x"))

	want := os.FileMode(cfg.EffectiveFileMode())
	for _, name := range names {
		if got := statFile(t, sessionDir, name).Mode().Perm(); got != want {
			t.Errorf("%s mode = %v, want %v", name, got, want)
		}
	}
}
