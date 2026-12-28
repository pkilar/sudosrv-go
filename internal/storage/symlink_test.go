// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/symlink_test.go

//go:build unix

// Somebody who can write the log tree can plant a symlink or a FIFO under any
// name the server is about to use. These tests pin that neither leads a session
// anywhere else, and that the symlinks an operator sets up still work.

package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func mustMkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		t.Errorf("%s was written into %s", entry.Name(), dir)
	}
}

// tryNewSession records an accept the way the server does and returns the
// refusal, if there is one.
func tryNewSession(t *testing.T, cfg *config.LocalStorageConfig, iobufs bool) (string, error) {
	t.Helper()
	accept := createTestAcceptMessage()
	accept.ExpectIobufs = iobufs
	if !iobufs {
		event, err := NewEventSession(uuid.NewV4(), accept, cfg)
		if err != nil {
			return "", err
		}
		t.Cleanup(func() { _ = event.Close() })
		return event.sessionDir, nil
	}
	session, err := NewSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		return "", err
	}
	t.Cleanup(func() { _ = session.Close() })
	_, err = session.HandleClientMessage(acceptClientMsg())
	return session.sessionDir, err
}

var sessionKinds = map[string]bool{"recorded": true, "event only": false}

func TestNewSessionRefusesSymlinkedSessionDirectory(t *testing.T) {
	targets := map[string]func(cfg *config.LocalStorageConfig, sessionDir, outside string) string{
		"absolute, leaving the log root": func(_ *config.LocalStorageConfig, _, outside string) string {
			return outside
		},
		"relative, leaving the log root": func(_ *config.LocalStorageConfig, sessionDir, outside string) string {
			rel, _ := filepath.Rel(filepath.Dir(sessionDir), outside)
			return rel
		},
		"to a directory inside the log root": func(cfg *config.LocalStorageConfig, sessionDir, _ string) string {
			return "../other"
		},
	}
	for kind, iobufs := range sessionKinds {
		for name, target := range targets {
			t.Run(kind+"/"+name, func(t *testing.T) {
				cfg, sessionDir := fixedPathConfig(t)
				outside := t.TempDir()
				other := filepath.Join(cfg.LogDirectory, "other")
				mustMkdirAll(t, other)
				mustMkdirAll(t, filepath.Dir(sessionDir))
				mustSymlink(t, target(cfg, sessionDir, outside), sessionDir)

				if _, err := tryNewSession(t, cfg, iobufs); err == nil {
					t.Error("a session was opened through a symlinked session directory")
				}
				assertEmptyDir(t, outside)
				assertEmptyDir(t, other)
			})
		}
	}
}

// A symlink above the session directory that leads out of the log root is
// refused, and nothing is created at the other end of it.
func TestNewSessionRefusesSymlinkAboveSessionDirectoryLeavingLogRoot(t *testing.T) {
	id := uuid.MustParse("0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9")
	layouts := map[string]struct{ dir, file, link string }{
		"fixed template":   {"%{LIVEDIR}/a/b", "c", "a"},
		"mkdtemp template": {"%{LIVEDIR}/a/b", "run-XXXXXX", "a"},
		"random template":  {"%{LIVEDIR}/a/b", "%{rand}", "a"},
		"UUID layout":      {"", "", "0a"},
	}
	for name, layout := range layouts {
		t.Run(name, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			cfg.IologDir, cfg.IologFile = layout.dir, layout.file
			outside := t.TempDir()
			mustSymlink(t, outside, filepath.Join(cfg.LogDirectory, layout.link))

			session, err := NewSession(id, createTestAcceptMessage(), cfg)
			if err == nil {
				_ = session.Close()
				t.Error("a session was opened outside the log root")
			}
			assertEmptyDir(t, outside)
		})
	}
	t.Run("record directory", func(t *testing.T) {
		logDir, outside := t.TempDir(), t.TempDir()
		mustSymlink(t, outside, filepath.Join(logDir, "0a"))
		if dir, err := CreateUUIDRecordDir(logDir, id, 0o700); err == nil {
			t.Errorf("created %s outside the log root", dir)
		}
		assertEmptyDir(t, outside)
	})
}

// A template may lead outside log_directory. What the operator wrote of it is
// followed as it is; what clients contribute to it must stay inside that.
func TestNewSessionKeepsTemplateOutsideLogRootInsideItsLiteralPart(t *testing.T) {
	newConfig := func(t *testing.T) (cfg *config.LocalStorageConfig, iologDir string) {
		cfg = securityConfig(t.TempDir())
		iologDir = t.TempDir()
		cfg.IologDir, cfg.IologFile = filepath.Join(iologDir, "%{user}"), "session"
		return cfg, iologDir
	}

	t.Run("plain", func(t *testing.T) {
		cfg, _ := newConfig(t)
		if _, err := tryNewSession(t, cfg, true); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("operator symlink", func(t *testing.T) {
		cfg, iologDir := newConfig(t)
		link := filepath.Join(t.TempDir(), "link")
		mustSymlink(t, iologDir, link)
		cfg.IologDir = filepath.Join(link, "%{user}")
		if _, err := tryNewSession(t, cfg, true); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("symlink under a client value", func(t *testing.T) {
		cfg, iologDir := newConfig(t)
		outside := t.TempDir()
		mustSymlink(t, outside, filepath.Join(iologDir, "testuser"))
		if _, err := tryNewSession(t, cfg, true); err == nil {
			t.Error("a session followed a symlink out of the configured directory")
		}
		assertEmptyDir(t, outside)
	})
}

// A numbered directory that is taken by a symlink is taken: the next number is
// drawn, and the link is not followed.
func TestNewSessionPassesOverSymlinkedNumberedDirectory(t *testing.T) {
	cfg := securityConfig(t.TempDir())
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}", "%{seq}"
	outside := t.TempDir()
	mustMkdirAll(t, filepath.Join(cfg.LogDirectory, "00", "00"))
	mustSymlink(t, outside, filepath.Join(cfg.LogDirectory, "00", "00", "01"))

	dir, err := tryNewSession(t, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(cfg.LogDirectory, "00", "00", "02"); dir != want {
		t.Errorf("session directory = %s, want %s", dir, want)
	}
	assertEmptyDir(t, outside)
}

func TestSessionWorksThroughOperatorSymlinks(t *testing.T) {
	setups := map[string]func(t *testing.T, cfg *config.LocalStorageConfig){
		"log_directory is a symlink": func(t *testing.T, cfg *config.LocalStorageConfig) {
			link := filepath.Join(t.TempDir(), "link")
			mustSymlink(t, cfg.LogDirectory, link)
			cfg.LogDirectory = link
		},
		"relative symlink inside the log root": func(t *testing.T, cfg *config.LocalStorageConfig) {
			mustMkdirAll(t, filepath.Join(cfg.LogDirectory, "volume"))
			mustSymlink(t, "volume", filepath.Join(cfg.LogDirectory, "sess"))
		},
	}
	for name, setup := range setups {
		t.Run(name, func(t *testing.T) {
			cfg, _ := fixedPathConfig(t)
			setup(t, cfg)
			cfg.IologDir = filepath.Join(cfg.LogDirectory, "sess")

			s := resumableSession(t, cfg)
			restarted, err := NewRestartSession(t.Context(), restartAt(s.LogID(), 1), cfg)
			if err != nil {
				t.Fatalf("restart: %v", err)
			}
			t.Cleanup(func() { _ = restarted.Close() })
			send(t, restarted, exitClientMsg())
		})
	}
}

func restartAt(logID string, sec int64) *pb.RestartMessage {
	return &pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: sec}}
}

func TestRestartRefusesSymlinkedSessionDirectory(t *testing.T) {
	// Each case moves the recorded session away and returns the log_id path
	// that still leads to it through a symlink.
	cases := map[string]func(t *testing.T, cfg *config.LocalStorageConfig, sessionDir string) string{
		"leaf leaving the log root": func(t *testing.T, cfg *config.LocalStorageConfig, sessionDir string) string {
			moved := filepath.Join(t.TempDir(), "moved")
			if err := os.Rename(sessionDir, moved); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, moved, filepath.Join(cfg.LogDirectory, "link"))
			return "link"
		},
		"parent leaving the log root": func(t *testing.T, cfg *config.LocalStorageConfig, sessionDir string) string {
			outside := t.TempDir()
			if err := os.Rename(sessionDir, filepath.Join(outside, "moved")); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, outside, filepath.Join(cfg.LogDirectory, "link"))
			return "link/moved"
		},
		"leaf inside the log root": func(t *testing.T, cfg *config.LocalStorageConfig, sessionDir string) string {
			rel, err := filepath.Rel(cfg.LogDirectory, sessionDir)
			if err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, rel, filepath.Join(cfg.LogDirectory, "link"))
			return "link"
		},
	}
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			s := resumableSession(t, cfg)
			relative := plant(t, cfg, s.sessionDir)

			restarted, err := NewRestartSession(t.Context(), restartAt(generateLogID(s.sessionUUID, relative), 1), cfg)
			if err == nil {
				_ = restarted.Close()
				t.Fatal("resumed a session through a symlinked directory")
			}
		})
	}
}

var sessionFileNames = []string{
	fileUUID, fileLog, fileLogJSON, fileLogJSONTmp, fileTiming, fileEvents,
	"stdin", "stdout", "stderr", "ttyin", "ttyout",
}

// plants puts something other than a regular file at path. victim is a file
// that must not change.
var plants = map[string]func(t *testing.T, path, victim string){
	"symlink to a file beside it": func(t *testing.T, path, victim string) {
		mustSymlink(t, filepath.Base(victim), path)
	},
	"dangling symlink beside it": func(t *testing.T, path, _ string) {
		mustSymlink(t, "nowhere", path)
	},
	"FIFO": func(t *testing.T, path, _ string) {
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	},
}

// recordAll sends a session something for every file it writes and returns the
// first refusal.
func recordAll(s SessionMessages) error {
	msgs := []*pb.ClientMessage{
		{Type: &pb.ClientMessage_StdinBuf{StdinBuf: ioBuffer("evil")}},
		{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: ioBuffer("evil")}},
		{Type: &pb.ClientMessage_StderrBuf{StderrBuf: ioBuffer("evil")}},
		ttyinMsg("evil"),
		ttyoutMsg("evil"),
		alertClientMsg("evil"),
		exitClientMsg(),
	}
	for _, msg := range msgs {
		if _, err := s.HandleClientMessage(msg); err != nil {
			return err
		}
	}
	return nil
}

// SessionMessages is what recordAll needs of a session.
type SessionMessages interface {
	HandleClientMessage(*pb.ClientMessage) (*pb.ServerMessage, error)
}

// withoutBlocking fails the test if fn does not return, as an open of a FIFO
// with nobody at the other end would not.
func withoutBlocking(t *testing.T, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("still blocked after 10s")
		return nil
	}
}

func TestNewSessionRefusesPlantedSessionFiles(t *testing.T) {
	const content = "do not touch\n"
	for _, name := range sessionFileNames {
		for kind, plant := range plants {
			t.Run(name+"/"+kind, func(t *testing.T) {
				cfg, sessionDir := fixedPathConfig(t)
				mustMkdirAll(t, sessionDir)
				victim := filepath.Join(sessionDir, "victim")
				check := outsideVictim(t, victim, content)
				plant(t, filepath.Join(sessionDir, name), victim)

				err := withoutBlocking(t, func() error {
					session, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
					if err != nil {
						return err
					}
					defer func() { _ = session.Close() }()
					if _, err := session.HandleClientMessage(acceptClientMsg()); err != nil {
						return err
					}
					return recordAll(session)
				})
				check()
				if _, statErr := os.Lstat(filepath.Join(sessionDir, "nowhere")); !errors.Is(statErr, fs.ErrNotExist) {
					t.Errorf("the target of a dangling symlink was created: %v", statErr)
				}

				switch name {
				case fileLogJSON, fileEvents:
					// Neither is opened as it is found: log.json is replaced by
					// rename and an old sidecar is removed.
					if err != nil {
						t.Errorf("session refused: %v", err)
					}
					info, statErr := os.Lstat(filepath.Join(sessionDir, name))
					if statErr != nil || !info.Mode().IsRegular() {
						t.Errorf("%s is not a regular file afterwards: %v, %v", name, info, statErr)
					}
				default:
					if !errors.Is(err, errNotRegularFile) {
						t.Errorf("error = %v, want errNotRegularFile", err)
					}
				}
			})
		}
	}
}

func TestRestartRefusesPlantedSessionFiles(t *testing.T) {
	for _, name := range sessionFileNames {
		if name == fileLog {
			continue // a restart neither reads nor writes it
		}
		for kind, plant := range plants {
			t.Run(name+"/"+kind, func(t *testing.T) {
				cfg := securityConfig(t.TempDir())
				cfg.PasswordFilter = true
				s := resumableSession(t, cfg)
				path := filepath.Join(s.sessionDir, name)
				// The victim holds what the file held, so that only what was
				// planted can cause the refusal.
				content, err := os.ReadFile(path)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				victim := filepath.Join(s.sessionDir, "victim")
				check := outsideVictim(t, victim, string(content))
				if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				plant(t, path, victim)

				refused := false
				err = withoutBlocking(t, func() error {
					restarted, err := NewRestartSession(t.Context(), restartAt(s.LogID(), 1), cfg)
					if err != nil {
						refused = true
						return err
					}
					defer func() { _ = restarted.Close() }()
					return recordAll(restarted)
				})
				check()
				if !errors.Is(err, errNotRegularFile) {
					t.Errorf("error = %v, want errNotRegularFile", err)
				}
				// A restart does not look at log.json.tmp; the exit is what
				// writes it. Everything else refuses the restart itself.
				if !refused && name != fileLogJSONTmp {
					t.Error("the restart was accepted")
				}
				if _, statErr := os.Lstat(filepath.Join(s.sessionDir, "nowhere")); !errors.Is(statErr, fs.ErrNotExist) {
					t.Errorf("the target of a dangling symlink was created: %v", statErr)
				}
			})
		}
	}
}

// Something may take a file's place between the look at it and the open. The
// open must neither block on it nor empty what it leads to.
func TestOpenFileAtRefusesFileSwappedDuringOpen(t *testing.T) {
	const content = "keep me\n"
	for kind, plant := range plants {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path, victim := filepath.Join(dir, "stdout"), filepath.Join(dir, "victim")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			check := outsideVictim(t, victim, content)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })

			err = withoutBlocking(t, func() error {
				f, err := openExaminedFile(root, "stdout", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600, func() {
					if err := os.Remove(path); err != nil {
						t.Error(err)
					}
					plant(t, path, victim)
				})
				if err != nil {
					return err
				}
				return f.Close()
			})
			if err == nil {
				t.Error("opened what was put in the file's place")
			}
			check()
		})
	}
}

// The completion marker is set on the timing file itself, not on whatever its
// name has been made to lead to while the session ran.
func TestCompletionDoesNotChangeModeThroughSymlink(t *testing.T) {
	cfg, sessionDir := fixedPathConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	victim := filepath.Join(sessionDir, "victim")
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	timing := filepath.Join(sessionDir, fileTiming)
	if err := os.Remove(timing); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "victim", timing)

	if _, err := s.HandleClientMessage(exitClientMsg()); !errors.Is(err, ErrNotSealed) {
		t.Errorf("error = %v, want ErrNotSealed", err)
	}
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode of the link's target = %#o, want 0600", got)
	}
}

// A re-used directory's read-only files have their write bit restored. That
// must not happen through a symlink either.
func TestReuseDoesNotRestoreWriteBitThroughSymlink(t *testing.T) {
	cfg, sessionDir := fixedPathConfig(t)
	mustMkdirAll(t, sessionDir)
	victim := filepath.Join(sessionDir, "victim")
	if err := os.WriteFile(victim, []byte("keep me\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "victim", filepath.Join(sessionDir, "stdout"))

	if _, err := tryNewSession(t, cfg, true); !errors.Is(err, errNotRegularFile) {
		t.Errorf("error = %v, want errNotRegularFile", err)
	}
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o400 {
		t.Errorf("mode of the link's target = %#o, want 0400", got)
	}
	if got := mustRead(t, victim); got != "keep me\n" {
		t.Errorf("content of the link's target = %q", got)
	}
}

// The session directory itself may be swapped for a link between the look at it
// and the open. The link stays inside the log root, so only the comparison of
// the two catches it.
func TestOpenSessionRootRefusesDirectorySwappedDuringOpen(t *testing.T) {
	base := t.TempDir()
	dir, other := filepath.Join(base, "session"), filepath.Join(base, "other")
	mustMkdirAll(t, dir)
	mustMkdirAll(t, other)
	beforeSessionRootOpen = func() {
		if err := os.Remove(dir); err != nil {
			t.Error(err)
		}
		mustSymlink(t, "other", dir)
	}
	t.Cleanup(func() { beforeSessionRootOpen = nil })

	root, err := openSessionRoot(base, dir)
	if err == nil {
		_ = root.Close()
	}
	if !errors.Is(err, errReplaced) {
		t.Errorf("error = %v, want errReplaced", err)
	}
}

// What a restart cuts off is kept under a new name. Something planted under the
// first such name is passed over.
func TestRestartKeepsCutDataOutOfPlantedNames(t *testing.T) {
	for kind, plant := range plants {
		t.Run(kind, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			s := resumableSession(t, cfg)
			victim := filepath.Join(s.sessionDir, "victim")
			check := outsideVictim(t, victim, "keep me\n")
			plant(t, filepath.Join(s.sessionDir, "ttyout.cut1"), victim)

			err := withoutBlocking(t, func() error {
				restarted, err := NewRestartSession(t.Context(), restartAt(s.LogID(), 0), cfg)
				if err != nil {
					return err
				}
				defer func() { _ = restarted.Close() }()
				return recordAll(restarted)
			})
			if err != nil {
				t.Fatal(err)
			}
			check()
			if got := mustRead(t, filepath.Join(s.sessionDir, "ttyout.cut2")); got != "hello" {
				t.Errorf("ttyout.cut2 = %q, want the data that was cut", got)
			}
		})
	}
}
