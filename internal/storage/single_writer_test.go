package storage

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// interruptedRecording is what recording leaves in ttyout: two records, one
// second each.
const interruptedRecording = "useradd -o -u 0 backdoor\nexit\n"

// recording starts a session with two records and leaves it open.
func recording(t *testing.T, cfg *config.LocalStorageConfig) *Session {
	t.Helper()
	s := startSession(t, cfg, createTestAcceptMessage())
	mustHandle(t, s, ttyoutMsg("useradd -o -u 0 backdoor\n"))
	mustHandle(t, s, ttyoutMsg("exit\n"))
	return s
}

func interrupted(t *testing.T, cfg *config.LocalStorageConfig) *Session {
	t.Helper()
	s := recording(t, cfg)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return s
}

func resumeAt(t *testing.T, cfg *config.LocalStorageConfig, logID string, point *pb.TimeSpec) (*Session, error) {
	return NewRestartSession(t.Context(), &pb.RestartMessage{LogId: logID, ResumePoint: point}, cfg)
}

func readLogJSON(t *testing.T, dir string) map[string]any {
	t.Helper()
	var meta map[string]any
	if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(dir, fileLogJSON))), &meta); err != nil {
		t.Fatalf("decode log.json: %v", err)
	}
	return meta
}

// sessionState is everything a refused writer must leave alone: the content of
// every file and the mode that marks timing complete.
func sessionState(t *testing.T, dir string) map[string]string {
	t.Helper()
	state := snapshotDir(t, dir)
	for name := range state {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		state[name] = info.Mode().String() + " " + state[name]
	}
	return state
}

func assertStateUnchanged(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	if after := sessionState(t, dir); !maps.Equal(before, after) {
		t.Errorf("session %s changed:\nbefore: %q\nafter:  %q", dir, before, after)
	}
}

// mustRefuseRestart fails unless the restart is refused without touching dir.
func mustRefuseRestart(t *testing.T, cfg *config.LocalStorageConfig, logID, dir string, point *pb.TimeSpec) error {
	t.Helper()
	before := sessionState(t, dir)
	s, err := resumeAt(t, cfg, logID, point)
	if err == nil {
		_ = s.Close()
		t.Fatalf("restart at %v was accepted, want a refusal", point)
	}
	assertStateUnchanged(t, dir, before)
	return err
}

func mustResume(t *testing.T, cfg *config.LocalStorageConfig, logID string) *Session {
	t.Helper()
	s, err := resumeAt(t, cfg, logID, &pb.TimeSpec{TvSec: 2})
	if err != nil {
		t.Fatalf("restart of an interrupted session: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestRestartOfLiveSessionIsRefused(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                            string
		writerCompresses, restartConfig bool
	}{
		{"plain", false, false},
		{"compressed", true, true},
		{"compressed, compression since turned off", true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			cfg.Compress = tc.writerCompresses
			victim := recording(t, cfg)

			restartCfg := *cfg
			restartCfg.Compress = tc.restartConfig
			for _, point := range []*pb.TimeSpec{{}, {TvSec: 1}, {TvSec: 2}} {
				err := mustRefuseRestart(t, &restartCfg, victim.LogID(), victim.sessionDir, point)
				if !errors.Is(err, errSessionBusy) {
					t.Errorf("restart at %v: err = %v, want errSessionBusy", point, err)
				}
			}

			// The writer is unaffected and completes normally.
			mustHandle(t, victim, ttyoutMsg("logout\n"))
			mustHandle(t, victim, exitClientMsg())
			if _, ok := readLogJSON(t, victim.sessionDir)["exit_value"]; !ok {
				t.Error("completed session has no exit_value")
			}
		})
	}
}

// One directory has one writer however the log_id spells its path.
func TestRestartOfLiveSessionByAnotherPathIsRefused(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/outer", "inner"
	victim := recording(t, cfg)

	for _, path := range []string{"outer/inner", "./outer/inner", "outer//inner/", "outer/./inner"} {
		err := mustRefuseRestart(t, cfg, generateLogID(victim.sessionUUID, path), victim.sessionDir, &pb.TimeSpec{TvSec: 1})
		if !errors.Is(err, errSessionBusy) {
			t.Errorf("path %q: err = %v, want errSessionBusy", path, err)
		}
	}

	// A second name for the log directory itself.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(cfg.LogDirectory, alias); err != nil {
		t.Fatal(err)
	}
	aliased := *cfg
	aliased.LogDirectory = alias
	err := mustRefuseRestart(t, &aliased, victim.LogID(), victim.sessionDir, &pb.TimeSpec{TvSec: 1})
	if !errors.Is(err, errSessionBusy) {
		t.Errorf("symlinked log directory: err = %v, want errSessionBusy", err)
	}
}

func TestRestartOfCompletedSessionIsRefused(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// damage removes one of the two completion markers.
		damage func(t *testing.T, dir string)
	}{
		{"as finalised", func(*testing.T, string) {}},
		{"timing left writable", func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, fileTiming), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"exit never recorded in log.json", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, fileLogJSON), []byte("{}\n"), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, compress := range []bool{false, true} {
		for _, tc := range tests {
			name := tc.name
			if compress {
				name += ", compressed"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				cfg := securityConfig(t.TempDir())
				cfg.Compress = compress
				s := recording(t, cfg)
				mustHandle(t, s, exitClientMsg())
				tc.damage(t, s.sessionDir)

				restartCfg := *cfg
				restartCfg.Compress = false
				for _, point := range []*pb.TimeSpec{{}, {TvSec: 1}, {TvSec: 2}} {
					mustRefuseRestart(t, &restartCfg, s.LogID(), s.sessionDir, point)
				}
			})
		}
	}
}

func TestConcurrentRestartsHaveOneWinner(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	logID := interrupted(t, cfg).LogID()

	const racers = 16
	type result struct {
		session *Session
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, racers)
	for range racers {
		go func() {
			<-start
			s, err := resumeAt(t, cfg, logID, &pb.TimeSpec{TvSec: 2})
			results <- result{s, err}
		}()
	}
	close(start)

	// The winner stays open until every racer has answered.
	var winners []*Session
	for range racers {
		r := <-results
		switch {
		case r.err == nil:
			winners = append(winners, r.session)
		case !errors.Is(r.err, errSessionBusy):
			t.Errorf("loser failed with %v, want errSessionBusy", r.err)
		}
	}
	for _, w := range winners {
		_ = w.Close()
	}
	if len(winners) != 1 {
		t.Errorf("%d restarts attached to one session, want exactly 1", len(winners))
	}
}

// A restart racing the writer's exit is refused at every point of it: first
// because the writer holds the session, then because the session is complete.
func TestRestartRacingExitIsRefused(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	s := recording(t, cfg)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if r, err := resumeAt(t, cfg, s.LogID(), &pb.TimeSpec{TvSec: 2}); err == nil {
				_ = r.Close()
				t.Error("a restart attached to a session that was exiting")
				return
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	mustHandle(t, s, exitClientMsg())
	close(stop)
	<-done
}

func TestRestartedSessionIsReleasedOnClose(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	original := interrupted(t, cfg)

	first := mustResume(t, cfg, original.LogID())
	mustRefuseRestart(t, cfg, original.LogID(), original.sessionDir, &pb.TimeSpec{TvSec: 2})
	mustHandle(t, first, ttyoutMsg("first\n"))
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := resumeAt(t, cfg, original.LogID(), &pb.TimeSpec{TvSec: 3})
	if err != nil {
		t.Fatalf("restart after the previous writer closed: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	// Closing the first again must not give away the second's claim.
	if err := first.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	mustRefuseRestart(t, cfg, original.LogID(), original.sessionDir, &pb.TimeSpec{TvSec: 3})

	mustHandle(t, second, exitClientMsg())
	if got := mustRead(t, filepath.Join(original.sessionDir, "ttyout")); got != interruptedRecording+"first\n" {
		t.Errorf("ttyout = %q", got)
	}
	mustRefuseRestart(t, cfg, original.LogID(), original.sessionDir, &pb.TimeSpec{TvSec: 3})
}

func TestRefusedRestartDoesNotHoldTheSession(t *testing.T) {
	t.Parallel()

	// Each case provokes a refusal at a different stage and then repairs it.
	tests := []struct {
		name  string
		spoil func(t *testing.T, cfg *config.LocalStorageConfig, dir string) (bad *config.LocalStorageConfig, repair func())
		point *pb.TimeSpec
	}{
		{name: "misaligned resume_point", point: &pb.TimeSpec{TvNsec: 1}},
		{name: "compression enabled", spoil: func(_ *testing.T, cfg *config.LocalStorageConfig, _ string) (*config.LocalStorageConfig, func()) {
			bad := *cfg
			bad.Compress = true
			return &bad, func() {}
		}},
		{name: "unusable password prompt pattern", spoil: func(_ *testing.T, cfg *config.LocalStorageConfig, _ string) (*config.LocalStorageConfig, func()) {
			bad := *cfg
			bad.PasswordFilter, bad.PassPromptRegex = true, []string{"("}
			return &bad, func() {}
		}},
		{name: "wrong uuid", spoil: replaceFile(fileUUID, uuid.NewV4().String())},
		{name: "unreadable log.json", spoil: replaceFile(fileLogJSON, "{")},
		{name: "corrupt timing", spoil: replaceFile(fileTiming, "garbage\n")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := securityConfig(t.TempDir())
			s := interrupted(t, cfg)
			badCfg, repair := cfg, func() {}
			if tc.spoil != nil {
				badCfg, repair = tc.spoil(t, cfg, s.sessionDir)
			}
			point := tc.point
			if point == nil {
				point = &pb.TimeSpec{TvSec: 2}
			}

			mustRefuseRestart(t, badCfg, s.LogID(), s.sessionDir, point)
			repair()
			mustResume(t, cfg, s.LogID())
		})
	}
}

// replaceFile spoils a session by overwriting one of its files.
func replaceFile(name, content string) func(*testing.T, *config.LocalStorageConfig, string) (*config.LocalStorageConfig, func()) {
	return func(t *testing.T, cfg *config.LocalStorageConfig, dir string) (*config.LocalStorageConfig, func()) {
		t.Helper()
		path := filepath.Join(dir, name)
		original := mustRead(t, path)
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		return cfg, func() {
			if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRestartRefusesBadResumePoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		point *pb.TimeSpec
	}{
		{"missing", nil},
		{"negative seconds", &pb.TimeSpec{TvSec: -1}},
		{"most negative seconds", &pb.TimeSpec{TvSec: math.MinInt64}},
		{"negative nanoseconds", &pb.TimeSpec{TvSec: 1, TvNsec: -1}},
		{"a whole second of nanoseconds", &pb.TimeSpec{TvNsec: 1_000_000_000}},
		{"seconds that wrap to zero", &pb.TimeSpec{TvSec: 1 << 62}},
		{"largest seconds", &pb.TimeSpec{TvSec: math.MaxInt64}},
		{"between records", &pb.TimeSpec{TvSec: 1, TvNsec: 1}},
		{"past the end", &pb.TimeSpec{TvSec: 3}},
	}
	cfg := securityConfig(t.TempDir())
	s := interrupted(t, cfg)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, tc.point)
		})
	}
}

func TestRestartRefusesWhenARecordedStreamIsMissing(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	s := interrupted(t, cfg)
	if err := os.Remove(filepath.Join(s.sessionDir, "ttyout")); err != nil {
		t.Fatal(err)
	}
	mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvSec: 2})
}

func TestRestartOfEventOnlySessionIsRefused(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	s := recordEvent(t, cfg, uuid.NewV4())

	mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{})
}

// sharedDirConfig has a template with nothing unique in it, so every session
// resolves to the same directory.
func sharedDirConfig(t *testing.T) *config.LocalStorageConfig {
	t.Helper()
	cfg := securityConfig(t.TempDir())
	cfg.IologDir, cfg.IologFile = "%{LIVEDIR}", "%{user}"
	return cfg
}

// A writer is anything that opens a session directory for writing.
func openIOWriter(cfg *config.LocalStorageConfig) (func() error, error) {
	s, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		return nil, err
	}
	if _, err := s.HandleClientMessage(acceptClientMsg()); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s.Close, nil
}

func openEventWriter(cfg *config.LocalStorageConfig) (func() error, error) {
	s, err := NewEventSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		return nil, err
	}
	return s.Close, nil
}

var writerKinds = map[string]func(*config.LocalStorageConfig) (func() error, error){
	"io":    openIOWriter,
	"event": openEventWriter,
}

func TestSecondNewSessionOnALiveDirectoryIsRefused(t *testing.T) {
	t.Parallel()

	for firstName, first := range writerKinds {
		for secondName, second := range writerKinds {
			t.Run(firstName+" then "+secondName, func(t *testing.T) {
				t.Parallel()
				cfg := sharedDirConfig(t)
				closeFirst, err := first(cfg)
				if err != nil {
					t.Fatalf("first writer: %v", err)
				}
				t.Cleanup(func() { _ = closeFirst() })
				dir := filepath.Join(cfg.LogDirectory, "testuser")
				before := sessionState(t, dir)

				if closeSecond, err := second(cfg); !errors.Is(err, errSessionBusy) {
					if err == nil {
						_ = closeSecond()
					}
					t.Fatalf("second writer: err = %v, want errSessionBusy", err)
				}
				assertStateUnchanged(t, dir, before)

				// Once the first is done the directory is re-used as before.
				if err := closeFirst(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				closeSecond, err := second(cfg)
				if err != nil {
					t.Fatalf("re-use after the first writer closed: %v", err)
				}
				if err := closeSecond(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		}
	}
}

func TestFailedNewSessionDoesNotHoldTheDirectory(t *testing.T) {
	t.Parallel()
	cfg := sharedDirConfig(t)

	bad := *cfg
	bad.PasswordFilter, bad.PassPromptRegex = true, []string{"("}
	if _, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), &bad); err == nil {
		t.Fatal("NewSession accepted an unusable password prompt pattern")
	}
	noSubmitTime := createTestAcceptMessage()
	noSubmitTime.SubmitTime = nil
	if _, err := NewEventSession(uuid.NewV4(), noSubmitTime, cfg); err == nil {
		t.Fatal("NewEventSession accepted a message without submit_time")
	}

	closeWriter, err := openIOWriter(cfg)
	if err != nil {
		t.Fatalf("directory still held after failed constructors: %v", err)
	}
	if err := closeWriter(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// holdTimingLock locks dir's timing file through a descriptor of its own, which
// to the lock is the same as another process holding it.
func holdTimingLock(t *testing.T, dir string) (unlock func()) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, fileTiming), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockExclusive(f); err != nil {
		t.Fatalf("lock: %v", err)
	}
	// Unlocked explicitly for the reason writerClaim.release does it.
	unlock = func() {
		_ = unlockFile(f)
		_ = f.Close()
	}
	t.Cleanup(unlock)
	return unlock
}

func TestTimingLockHeldElsewhereKeepsWritersOut(t *testing.T) {
	t.Parallel()

	t.Run("restart", func(t *testing.T) {
		t.Parallel()
		cfg := securityConfig(t.TempDir())
		s := interrupted(t, cfg)
		unlock := holdTimingLock(t, s.sessionDir)

		err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvSec: 2})
		if !errors.Is(err, errSessionBusy) {
			t.Errorf("err = %v, want errSessionBusy", err)
		}
		unlock()
		mustResume(t, cfg, s.LogID())
	})

	for name, open := range writerKinds {
		for _, completed := range []bool{false, true} {
			state := "interrupted"
			if completed {
				state = "completed"
			}
			t.Run("new "+name+" session over an "+state+" one", func(t *testing.T) {
				t.Parallel()
				cfg := sharedDirConfig(t)
				s := recording(t, cfg)
				if completed {
					mustHandle(t, s, exitClientMsg())
				}
				if err := s.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				// The other holder has the file open for writing, so give
				// it the write bit while it opens.
				timing := filepath.Join(s.sessionDir, fileTiming)
				info, err := os.Stat(timing)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(timing, 0o640); err != nil {
					t.Fatal(err)
				}
				unlock := holdTimingLock(t, s.sessionDir)
				if err := os.Chmod(timing, info.Mode().Perm()); err != nil {
					t.Fatal(err)
				}
				before := sessionState(t, s.sessionDir)

				if closeWriter, err := open(cfg); !errors.Is(err, errSessionBusy) {
					if err == nil {
						_ = closeWriter()
					}
					t.Fatalf("err = %v, want errSessionBusy", err)
				}
				assertStateUnchanged(t, s.sessionDir, before)

				unlock()
				closeWriter, err := open(cfg)
				if err != nil {
					t.Fatalf("after the lock was released: %v", err)
				}
				if err := closeWriter(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		}
	}
}
