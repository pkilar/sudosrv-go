package eventlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// logfileSettings is a logfile event log writing to path.
func logfileSettings(path string) Settings {
	return Settings{Type: TypeLogfile, FilePath: path}
}

func logCommand(l *Logger, command string) {
	l.Log(&Event{Type: Accept, Time: time.Unix(1700000000, 0), SubmitUser: "alice", Command: command})
}

func commandsIn(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func expectCommands(t *testing.T, path string, want []string, unwanted ...string) {
	t.Helper()
	got := commandsIn(t, path)
	for _, command := range want {
		if !strings.Contains(got, command) {
			t.Errorf("%s is missing %s:\n%s", filepath.Base(path), command, got)
		}
	}
	for _, command := range unwanted {
		if strings.Contains(got, command) {
			t.Errorf("%s should not hold %s:\n%s", filepath.Base(path), command, got)
		}
	}
}

// newPreparedLogger returns a logger writing to oldPath with a switch to
// newPath prepared and not yet settled.
func newPreparedLogger(t *testing.T) (l *Logger, pending *Pending, oldPath, newPath string) {
	t.Helper()
	dir := t.TempDir()
	oldPath, newPath = filepath.Join(dir, "old.log"), filepath.Join(dir, "new.log")
	l = &Logger{}
	if err := l.Configure(logfileSettings(oldPath)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	pending, err := l.Prepare(logfileSettings(newPath))
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return l, pending, oldPath, newPath
}

func TestPrepareDoesNotMoveEventsUntilCommit(t *testing.T) {
	l, pending, oldPath, newPath := newPreparedLogger(t)

	logCommand(l, "/bin/before-commit")
	pending.Commit()
	logCommand(l, "/bin/after-commit")

	expectCommands(t, oldPath, []string{"/bin/before-commit"}, "/bin/after-commit")
	expectCommands(t, newPath, []string{"/bin/after-commit"}, "/bin/before-commit")
}

func TestDiscardedPreparationKeepsTheInstalledSink(t *testing.T) {
	l, pending, oldPath, newPath := newPreparedLogger(t)

	pending.Discard()
	pending.Commit() // too late to take effect
	logCommand(l, "/bin/after-discard")

	expectCommands(t, oldPath, []string{"/bin/after-discard"})
	expectCommands(t, newPath, nil, "/bin/after-discard")
}

func TestDiscardAfterCommitLeavesTheNewSinkOpen(t *testing.T) {
	l, pending, _, newPath := newPreparedLogger(t)

	pending.Commit()
	pending.Discard()
	pending.Commit()
	logCommand(l, "/bin/still-logged")

	expectCommands(t, newPath, []string{"/bin/still-logged"})
}

func TestFailedPrepareKeepsTheInstalledSink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.log")
	l := &Logger{}
	if err := l.Configure(logfileSettings(path)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	for name, s := range map[string]Settings{
		"unopenable logfile": logfileSettings(filepath.Join(dir, "absent", "events.log")),
		"invalid type":       {Type: "carrier-pigeon"},
		"invalid priority":   {Type: TypeSyslog, AcceptPriority: "loud"},
	} {
		if pending, err := l.Prepare(s); err == nil {
			pending.Discard()
			t.Errorf("%s: Prepare succeeded", name)
		}
	}
	logCommand(l, "/bin/still-here")
	expectCommands(t, path, []string{"/bin/still-here"})
}
