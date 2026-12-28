// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/events_durability_test.go

//go:build unix

package storage

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// sidecarSessions is one session of each kind that records events.
func sidecarSessions() map[string]func(t *testing.T) (messageHandler, *eventSidecar, string) {
	return map[string]func(t *testing.T) (messageHandler, *eventSidecar, string){
		"I/O session": func(t *testing.T) (messageHandler, *eventSidecar, string) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			return s, &s.events, s.sessionDir
		},
		"event-only session": func(t *testing.T) (messageHandler, *eventSidecar, string) {
			s := startEventSession(t, eventTestConfig(t))
			return s, &s.events, s.sessionDir
		},
	}
}

// tracingFile notes the order of writes and syncs, and can fail a sync.
type tracingFile struct {
	sidecarFile
	calls   []string
	syncErr error
}

func (f *tracingFile) Write(p []byte) (int, error) {
	f.calls = append(f.calls, "write")
	return f.sidecarFile.Write(p)
}

func (f *tracingFile) Sync() error {
	f.calls = append(f.calls, "sync")
	if f.syncErr != nil {
		return f.syncErr
	}
	return f.sidecarFile.Sync()
}

func TestEveryEventIsSyncedBeforeItIsAcknowledged(t *testing.T) {
	for kind, start := range sidecarSessions() {
		t.Run(kind, func(t *testing.T) {
			s, events, _ := start(t)
			send(t, s, alertClientMsg("opens the sidecar"))
			trace := &tracingFile{sidecarFile: events.file}
			events.file = trace

			for name, msg := range eventMessages() {
				trace.calls = nil
				send(t, s, msg)
				if want := []string{"write", "sync"}; !slices.Equal(trace.calls, want) {
					t.Errorf("%s: calls before the acknowledgement = %v, want %v", name, trace.calls, want)
				}
			}
		})
	}
}

func TestEventSyncFailureFailsTheMessageAndLeavesNoRecord(t *testing.T) {
	for kind, start := range sidecarSessions() {
		for name, msg := range eventMessages() {
			t.Run(kind+"/"+name, func(t *testing.T) {
				s, events, dir := start(t)
				send(t, s, alertClientMsg("stored before"))
				events.file = &tracingFile{sidecarFile: events.file, syncErr: syscall.EIO}

				resp, err := s.HandleClientMessage(msg)
				if !errors.Is(err, syscall.EIO) || resp != nil {
					t.Fatalf("got response %v, error %v; want no response and EIO", resp, err)
				}
				if got := readEvents(t, dir, ""); len(got) != 1 {
					t.Fatalf("after the failed sync the sidecar holds %v, want only the first record", got)
				}

				// The session stops at its first failure; the sidecar itself has
				// recovered.
				assertSessionStopped(t, s)
				appendAlert(t, events, "stored after")
				got := readEvents(t, dir, "")
				if len(got) != 2 || got[0]["reason"] != "stored before" || got[1]["reason"] != "stored after" {
					t.Errorf("records = %v", got)
				}
			})
		}
	}
}

func TestSessionDirectoryIsSyncedOnceBeforeTheFirstEvent(t *testing.T) {
	for kind, start := range sidecarSessions() {
		t.Run(kind, func(t *testing.T) {
			s, events, dir := start(t)
			var sizes []int64 // of the sidecar, at each directory sync
			events.syncDir = func(root *os.Root) error {
				sizes = append(sizes, statFile(t, dir, fileEvents).Size())
				return syncRootDir(root)
			}

			for range 3 {
				send(t, s, alertClientMsg("r"))
			}
			// The name exists by then, and nothing has been acknowledged.
			if want := []int64{0}; !slices.Equal(sizes, want) {
				t.Errorf("sidecar sizes at the directory syncs = %v, want %v", sizes, want)
			}
		})
	}
}

// A file that is already there may have been created by a run that stopped
// before its directory entry reached the disk.
func TestSessionDirectoryIsSyncedForASidecarAlreadyThere(t *testing.T) {
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	if err := os.WriteFile(filepath.Join(s.sessionDir, fileEvents), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	synced := 0
	s.events.syncDir = func(*os.Root) error { synced++; return nil }

	send(t, s, alertClientMsg("r"))
	if synced != 1 {
		t.Errorf("directory synced %d times, want once", synced)
	}
}

func TestEventIsRefusedUntilTheSessionDirectoryIsSynced(t *testing.T) {
	for kind, start := range sidecarSessions() {
		t.Run(kind, func(t *testing.T) {
			s, events, dir := start(t)
			failures := 2
			events.syncDir = func(root *os.Root) error {
				if failures > 0 {
					failures--
					return syscall.EIO
				}
				return syncRootDir(root)
			}

			resp, err := s.HandleClientMessage(alertClientMsg("refused"))
			if !errors.Is(err, syscall.EIO) || resp != nil {
				t.Fatalf("got response %v, error %v; want no response and EIO", resp, err)
			}
			assertSessionStopped(t, s)
			// The second attempt finds the file the first one created, which
			// must not let the sidecar skip the sync.
			err = events.append(eventAlert, map[string]any{"reason": "refused"})
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("second attempt: got %v, want EIO", err)
			}
			if size := statFile(t, dir, fileEvents).Size(); size != 0 {
				t.Fatalf("a refused event left %d bytes", size)
			}

			appendAlert(t, events, "stored")
			if got := readEvents(t, dir, ""); len(got) != 1 || got[0]["reason"] != "stored" {
				t.Errorf("records = %v", got)
			}
		})
	}
}

// Without a seam: a directory that may be written and searched but not read can
// be given the file and cannot be synced.
func TestEventInADirectoryThatCannotBeSyncedIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	if err := os.Chmod(s.sessionDir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(s.sessionDir, 0o700); err != nil {
			t.Error(err)
		}
	})

	if _, err := s.HandleClientMessage(alertClientMsg("r")); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("error = %v, want permission denied", err)
	}
}

// A symlink that appears between the look for the sidecar and its creation
// stays inside the session directory, so os.Root would follow it.
func TestEventSidecarPlantedWhileBeingCreatedIsNotWrittenThrough(t *testing.T) {
	for _, target := range []string{fileLogJSON, fileTiming, fileUUID, "elsewhere"} {
		t.Run(target, func(t *testing.T) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			send(t, s, outputMsg("x"))
			before := snapshot(t, s.sessionDir)
			s.events.beforeOpen = func() {
				s.events.beforeOpen = nil
				if err := os.Symlink(target, filepath.Join(s.sessionDir, fileEvents)); err != nil {
					t.Fatal(err)
				}
			}

			if _, err := s.HandleClientMessage(alertClientMsg("r")); !errors.Is(err, fs.ErrExist) {
				t.Errorf("error = %v, want the exclusive creation to fail", err)
			}
			if err := os.Remove(filepath.Join(s.sessionDir, fileEvents)); err != nil {
				t.Fatal(err)
			}
			if after := snapshot(t, s.sessionDir); !maps.Equal(before, after) {
				t.Errorf("session files changed from %q to %q", before, after)
			}
		})
	}
}

// The same, for a sidecar that is there and is swapped for a symlink.
func TestEventSidecarSwappedWhileBeingOpenedIsNotWrittenThrough(t *testing.T) {
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	path := filepath.Join(s.sessionDir, fileEvents)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logJSON, err := os.ReadFile(filepath.Join(s.sessionDir, fileLogJSON))
	if err != nil {
		t.Fatal(err)
	}
	s.events.beforeOpen = func() {
		if err := errors.Join(os.Remove(path), os.Symlink(fileLogJSON, path)); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := s.HandleClientMessage(alertClientMsg("r")); err == nil {
		t.Error("alert written through a swapped-in symlink was acknowledged")
	}
	after, err := os.ReadFile(filepath.Join(s.sessionDir, fileLogJSON))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(logJSON, after) {
		t.Errorf("log.json changed from %q to %q", logJSON, after)
	}
}

// Another process may complete the session after the restart first looked at
// its timing file and before the restart holds the lock.
func TestRestartOfASessionCompletedBeforeTheLockIsRefused(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("x"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	before := snapshot(t, s.sessionDir)

	completed := false
	beforeSessionLock = func() {
		completed = true
		if err := os.Chmod(filepath.Join(s.sessionDir, fileTiming), 0o440); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeSessionLock = nil })

	resumed, err := NewRestartSession(t.Context(), restartAtOneNanosecond(s.LogID()), cfg)
	if err == nil {
		t.Cleanup(func() { _ = resumed.Close() })
	}
	if !completed {
		t.Fatal("the restart never took the lock")
	}
	if !errors.Is(err, errTimingReadOnly) {
		t.Errorf("error = %v, want %v", err, errTimingReadOnly)
	}
	if after := snapshot(t, s.sessionDir); !maps.Equal(before, after) {
		t.Errorf("a refused restart changed the session from %q to %q", before, after)
	}
}
