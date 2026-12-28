// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/fsync_test.go

//go:build unix

// These tests pin local_storage.fsync_on_commit: with it, what a commit point
// covers is on disk before the commit point is returned; without it, nothing
// changes.
//
// They replace syncHandle, so none of them runs in parallel.

package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// syncLog stands in for the disk: it remembers what each sync covered.
type syncLog struct {
	files map[string]int64             // size of a file when last synced
	dirs  map[string]map[string]uint64 // names in a directory, with their inodes, when last synced
	calls int
	fail  func(path string) error // nil, or what a sync of path returns
}

func watchSyncs(t *testing.T) *syncLog {
	t.Helper()
	log := &syncLog{files: map[string]int64{}, dirs: map[string]map[string]uint64{}}
	real := syncHandle
	t.Cleanup(func() { syncHandle = real })
	syncHandle = func(f *os.File) error {
		path := filepath.Clean(f.Name())
		log.calls++
		if log.fail != nil {
			if err := log.fail(path); err != nil {
				return err
			}
		}
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.IsDir() {
			log.dirs[path] = dirEntries(t, path)
		} else {
			log.files[path] = info.Size()
		}
		return real(f)
	}
	return log
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("%s: no inode information", path)
	}
	return uint64(stat.Ino)
}

func dirEntries(t *testing.T, dir string) map[string]uint64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]uint64{}
	for _, entry := range entries {
		names[entry.Name()] = inode(t, filepath.Join(dir, entry.Name()))
	}
	return names
}

// assertDurable fails unless a crash now would lose nothing of the session in
// dir: every file's content and name, and the names leading to it from top.
// log.json is synced by its own writer before it is renamed into place, so only
// its name is checked here.
func (l *syncLog) assertDurable(t *testing.T, top, dir string) {
	t.Helper()
	for name, ino := range dirEntries(t, dir) {
		path := filepath.Join(dir, name)
		if got, ok := l.dirs[dir][name]; !ok || got != ino {
			t.Errorf("the entry of %s is not synced", name)
		}
		if name == fileLogJSON {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if size, ok := l.files[path]; !ok || size != info.Size() {
			t.Errorf("%s holds %d bytes, synced %d (ever synced: %v)", name, info.Size(), size, ok)
		}
	}
	for d := dir; d != top; d = filepath.Dir(d) {
		if _, ok := l.dirs[filepath.Dir(d)][filepath.Base(d)]; !ok {
			t.Errorf("the entry of %s in its parent is not synced", d)
		}
	}
}

func fsyncConfig(t *testing.T) *config.LocalStorageConfig {
	t.Helper()
	cfg := securityConfig(t.TempDir())
	cfg.FsyncOnCommit = true
	return cfg
}

// mustCommit sends msg and takes it as far as its commit point: an ExitMessage
// is answered with one, and any other record is made ready for the one that
// follows later.
func mustCommit(t *testing.T, s *Session, msg *pb.ClientMessage) {
	t.Helper()
	resp, err := s.HandleClientMessage(msg)
	if err != nil {
		t.Fatalf("%T: %v", msg.Type, err)
	}
	if msg.GetExitMsg() != nil {
		if resp.GetCommitPoint() == nil {
			t.Fatalf("%T: response %v; want a commit point", msg.Type, resp)
		}
		return
	}
	if resp != nil {
		t.Fatalf("%T: response %v; want none", msg.Type, resp)
	}
	if err := s.Commit(); err != nil {
		t.Fatalf("%T: commit: %v", msg.Type, err)
	}
}

// fsyncLayouts are the ways a session directory comes to be. top is the
// directory that was there before it.
var fsyncLayouts = map[string]func(t *testing.T, cfg *config.LocalStorageConfig) (top string){
	"UUID layout": func(_ *testing.T, cfg *config.LocalStorageConfig) string {
		return cfg.LogDirectory
	},
	"log_directory not there yet": func(_ *testing.T, cfg *config.LocalStorageConfig) string {
		top := cfg.LogDirectory
		cfg.LogDirectory = filepath.Join(top, "not", "yet")
		return top
	},
	"numbered template": func(_ *testing.T, cfg *config.LocalStorageConfig) string {
		cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/%{user}", "%{seq}"
		return cfg.LogDirectory
	},
	"mkdtemp template": func(_ *testing.T, cfg *config.LocalStorageConfig) string {
		cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/a/b", "run-XXXXXX"
		return cfg.LogDirectory
	},
	"template outside log_directory": func(t *testing.T, cfg *config.LocalStorageConfig) string {
		top := t.TempDir()
		cfg.IologDir, cfg.IologFile = filepath.Join(top, "not-yet", "%{user}"), "fixed"
		return top
	},
}

func TestFsyncOnCommitSyncsBeforeEveryCommitPoint(t *testing.T) {
	for name, layout := range fsyncLayouts {
		for _, compress := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: ", compressed"}[compress], func(t *testing.T) {
				log := watchSyncs(t)
				cfg := fsyncConfig(t)
				cfg.Compress = compress
				top := layout(t, cfg)

				s := startSession(t, cfg, createTestAcceptMessage())
				dir := s.sessionDir

				mustCommit(t, s, ttyoutMsg("first"))
				log.assertDurable(t, top, dir)

				// ttyin is created by this message.
				mustCommit(t, s, ttyinMsg("typed"))
				log.assertDurable(t, top, dir)

				send(t, s, ttyoutMsg("not yet acknowledged"))
				mustCommit(t, s, exitClientMsg())
				log.assertDurable(t, top, dir)
			})
		}
	}
}

func TestFsyncOnCommitSyncsEventOnlySession(t *testing.T) {
	log := watchSyncs(t)
	cfg := fsyncConfig(t)
	accept := createTestAcceptMessage()
	accept.ExpectIobufs = false
	s, err := NewEventSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	log.assertDurable(t, cfg.LogDirectory, s.sessionDir)

	if _, err := s.HandleClientMessage(exitClientMsg()); err != nil {
		t.Fatal(err)
	}
	log.assertDurable(t, cfg.LogDirectory, s.sessionDir)
}

// A session recorded without the setting, or by a run that crashed, is synced
// whole before the restarted session's first commit point.
func TestFsyncOnCommitSyncsResumedSession(t *testing.T) {
	cfg := fsyncConfig(t)
	cfg.FsyncOnCommit = false
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "earlier"), ioMsg("stdin", 1, "earlier input"))

	log := watchSyncs(t)
	cfg.FsyncOnCommit = true
	r := resumeSession(t, cfg, s.LogID(), 2)
	mustCommit(t, r, ioMsg("ttyout", 1, "later"))

	// events.jsonl syncs itself, record by record.
	log.files[filepath.Join(s.sessionDir, fileEvents)] = int64(len(mustRead(t, filepath.Join(s.sessionDir, fileEvents))))
	log.assertDurable(t, cfg.LogDirectory, s.sessionDir)
}

var errSync = errors.New("injected sync failure")

// failSyncOf makes syncs of paths ending in suffix fail.
func failSyncOf(suffix string) func(string) error {
	return func(path string) error {
		if strings.HasSuffix(path, suffix) {
			return errSync
		}
		return nil
	}
}

// A failed sync withholds the commit point and stops the session, which stays
// open to a restart.
func TestFsyncFailureWithholdsCommitPoint(t *testing.T) {
	messages := map[string]*pb.ClientMessage{
		"periodic commit point": ttyoutMsg("first"),
		"final commit point":    exitClientMsg(),
	}
	targets := map[string]func(dir string) string{
		"stream file":       func(string) string { return "/ttyout" },
		"idle stream file":  func(string) string { return "/stderr" },
		"timing file":       func(string) string { return "/" + fileTiming },
		"session directory": func(dir string) string { return dir },
	}
	for when, msg := range messages {
		for target, suffix := range targets {
			t.Run(when+"/"+target, func(t *testing.T) {
				log := watchSyncs(t)
				s := startSession(t, fsyncConfig(t), createTestAcceptMessage())
				log.fail = failSyncOf(suffix(s.sessionDir))

				resp, err := s.HandleClientMessage(msg)
				if msg.GetExitMsg() == nil && err == nil {
					err = s.Commit()
				}
				if resp != nil || !errors.Is(err, errSync) {
					t.Fatalf("response %v, error %v; want no response and the sync failure", resp, err)
				}
				// A later sync that succeeds proves nothing about the data
				// the failed one covered.
				log.fail = nil
				if resp, err := s.HandleClientMessage(ttyoutMsg("after")); resp != nil || !errors.Is(err, errSessionFailed) {
					t.Errorf("after the failure: response %v, error %v; want errSessionFailed", resp, err)
				}
				if err := s.Commit(); !errors.Is(err, errSessionFailed) {
					t.Errorf("commit after the failure: %v, want errSessionFailed", err)
				}
				info, err := os.Stat(filepath.Join(s.sessionDir, fileTiming))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm()&0o200 == 0 {
					t.Error("timing was marked complete")
				}
			})
		}
	}
}

// A failed sync while the session is being set up refuses the accept.
func TestFsyncFailureRefusesAccept(t *testing.T) {
	targets := map[string]func(cfg *config.LocalStorageConfig) func(string) error{
		"log_directory": func(cfg *config.LocalStorageConfig) func(string) error { return failSyncOf(cfg.LogDirectory) },
		"uuid file":     func(*config.LocalStorageConfig) func(string) error { return failSyncOf("/" + fileUUID) },
		"log file":      func(*config.LocalStorageConfig) func(string) error { return failSyncOf("/" + fileLog) },
		// The session directory is first synced for the rename of log.json.
		"log.json rename": func(cfg *config.LocalStorageConfig) func(string) error {
			return func(path string) error {
				if _, err := os.Stat(filepath.Join(path, fileLogJSON)); err == nil {
					return errSync
				}
				return nil
			}
		},
	}
	for name, target := range targets {
		for kind, iobufs := range sessionKinds {
			if name == "log file" && !iobufs {
				continue // an event-only session has none
			}
			t.Run(name+"/"+kind, func(t *testing.T) {
				log := watchSyncs(t)
				cfg := fsyncConfig(t)
				log.fail = target(cfg)
				if _, err := tryNewSession(t, cfg, iobufs); !errors.Is(err, errSync) {
					t.Errorf("error = %v, want the sync failure", err)
				}
			})
		}
	}
}

func TestFsyncFailureRefusesRestart(t *testing.T) {
	for _, suffix := range []string{"/" + fileUUID, "/" + fileLog, "parent"} {
		t.Run(suffix, func(t *testing.T) {
			log := watchSyncs(t)
			cfg := fsyncConfig(t)
			s := recordSession(t, cfg, ioMsg("ttyout", 1, "x"))
			target := suffix
			if suffix == "parent" {
				target = filepath.Dir(s.sessionDir)
			}
			log.fail = failSyncOf(target)

			err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 1})
			if !errors.Is(err, errSync) {
				t.Errorf("error = %v, want the sync failure", err)
			}
		})
	}
}

// Without the setting nothing is synced that was not before, and a disk that
// cannot sync streams changes nothing.
func TestWithoutFsyncOnCommitNothingMoreIsSynced(t *testing.T) {
	for name, layout := range fsyncLayouts {
		t.Run(name, func(t *testing.T) {
			log := watchSyncs(t)
			log.fail = func(string) error { return errSync }
			cfg := securityConfig(t.TempDir())
			layout(t, cfg)

			s := startSession(t, cfg, createTestAcceptMessage())
			mustCommit(t, s, ttyoutMsg("first"))
			mustCommit(t, s, ttyinMsg("typed"))
			mustCommit(t, s, exitClientMsg())
			if log.calls != 0 {
				t.Errorf("%d syncs, want none", log.calls)
			}
		})
	}
}
