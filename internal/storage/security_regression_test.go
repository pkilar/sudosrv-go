// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/security_regression_test.go

//go:build unix

// Security regression tests: each one pins a protection that already works, so
// that removing it cannot go unnoticed.

package storage

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"syscall"
	"testing"
	"testing/cryptotest"
	"time"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func securityConfig(logDir string) *config.LocalStorageConfig {
	return &config.LocalStorageConfig{LogDirectory: logDir, DirPermissions: 0o750, FilePermissions: 0o640}
}

// acceptWith returns the standard test AcceptMessage with string values
// replaced (or added) for the given info keys.
func acceptWith(values map[string]string) *pb.AcceptMessage {
	msg := createTestAcceptMessage()
	seen := make(map[string]bool, len(values))
	for _, info := range msg.InfoMsgs {
		if v, ok := values[info.GetKey()]; ok {
			info.Value = &pb.InfoMessage_Strval{Strval: v}
			seen[info.GetKey()] = true
		}
	}
	for k, v := range values {
		if !seen[k] {
			msg.InfoMsgs = append(msg.InfoMsgs, &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}})
		}
	}
	return msg
}

// startSession creates a session and feeds it its AcceptMessage.
func startSession(t *testing.T, cfg *config.LocalStorageConfig, accept *pb.AcceptMessage) *Session {
	t.Helper()
	session, err := NewSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}}
	if _, err := session.HandleClientMessage(msg); err != nil {
		t.Fatalf("HandleClientMessage(Accept): %v", err)
	}
	return session
}

func ioBuffer(data string) *pb.IoBuffer {
	return &pb.IoBuffer{Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte(data)}
}

func ttyoutMsg(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: ioBuffer(data)}}
}

func ttyinMsg(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: ioBuffer(data)}}
}

func exitClientMsg() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{RunTime: &pb.TimeSpec{TvSec: 5}}}}
}

func mustHandle(t *testing.T, s *Session, msg *pb.ClientMessage) {
	t.Helper()
	if _, err := s.HandleClientMessage(msg); err != nil {
		t.Fatalf("HandleClientMessage(%T): %v", msg.Type, err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// resumableSession records some output and closes without an ExitMessage, which
// leaves exactly the state a RestartMessage is allowed to resume.
func resumableSession(t *testing.T, cfg *config.LocalStorageConfig) *Session {
	t.Helper()
	session := startSession(t, cfg, createTestAcceptMessage())
	mustHandle(t, session, ttyoutMsg("hello"))
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return session
}

// restartErr runs NewRestartSession and closes the session if one came back.
func restartErr(t *testing.T, cfg *config.LocalStorageConfig, logID string) error {
	session, err := NewRestartSession(t.Context(), &pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: 1}}, cfg)
	if err == nil {
		_ = session.Close()
	}
	return err
}

func wantErrContaining(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("succeeded; want an error containing %q", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("error = %v; want one containing %q", err, substr)
	}
}

// Pins NewRestartSession's own log_id path checks. Without them any client can
// point a restart at a directory outside the log root and write into it. The
// planted session is genuine (matching uuid, writable timing), so the path is
// the only thing wrong with each request.
func TestRestartRejectsLogIDEscapingLogRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	logRoot := filepath.Join(base, "root")

	// plant moves a fresh resumable session to dir.
	plant := func(t *testing.T, dir string) uuid.UUID {
		t.Helper()
		s := resumableSession(t, securityConfig(t.TempDir()))
		if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(s.sessionDir, dir); err != nil {
			t.Fatal(err)
		}
		return s.sessionUUID
	}
	outside := filepath.Join(base, "outside")
	outsideID := plant(t, outside)
	inside := filepath.Join(logRoot, "inside")
	insideID := plant(t, inside)
	if err := os.Mkdir(filepath.Join(logRoot, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		id      uuid.UUID
		relPath string
		target  string
		wantErr string
	}{
		{"parent escape", outsideID, "../outside", outside, "path traversal detected"},
		{"nested parent escape", outsideID, "sub/../../outside", outside, "path traversal detected"},
		{"dotdot that stays inside", insideID, "sub/../inside", inside, "path traversal detected"},
		{"leading slash", insideID, "/inside", inside, "absolute path detected"},
		{"absolute path outside", outsideID, outside, outside, "absolute path detected"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotDir(t, tc.target)
			err := restartErr(t, securityConfig(logRoot), generateLogID(tc.id, tc.relPath))
			wantErrContaining(t, err, tc.wantErr)
			for name, data := range snapshotDir(t, tc.target) {
				if before[name] != data {
					t.Errorf("refused restart still changed %s", name)
				}
			}
		})
	}

	// Controls: both planted sessions are restartable when named legitimately.
	if err := restartErr(t, securityConfig(logRoot), generateLogID(insideID, "inside")); err != nil {
		t.Errorf("control: restart of the inside session failed: %v", err)
	}
	if err := restartErr(t, securityConfig(base), generateLogID(outsideID, "outside")); err != nil {
		t.Errorf("control: restart of the outside session under its own root failed: %v", err)
	}
}

// Pins the refusals for things that are not a resumable I/O session. Without
// them a client can reopen an audit record that was never meant to be appended
// to, or crash the constructor with a truncated log_id. (UUID mismatch and
// completed sessions are pinned by TestNewRestartSession.)
func TestRestartRejectsUnrestartableLogIDs(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())

	s := resumableSession(t, cfg)
	shortID := func(n int) string {
		return base64.StdEncoding.EncodeToString(s.sessionUUID[:n])
	}

	event, err := NewEventSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewEventSession: %v", err)
	}
	if err := event.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A reject record is a directory holding only log.json.
	if err := os.Mkdir(filepath.Join(cfg.LogDirectory, "rejected"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.LogDirectory, "rejected", "log.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, logID, wantErr string
	}{
		{"empty log_id", "", "too short"},
		{"15 decoded bytes", shortID(15), "too short"},
		{"event-only session", event.LogID(), "failed to stat timing file"},
		{"reject record", generateLogID(uuid.NewV4(), "rejected"), "failed to read uuid file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantErrContaining(t, restartErr(t, cfg, tc.logID), tc.wantErr)
		})
	}
}

// outsideVictim is a file a hostile symlink points at.
func outsideVictim(t *testing.T, path, content string) (check func()) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	return func() {
		t.Helper()
		if got := mustRead(t, path); got != content {
			t.Errorf("file outside the session directory was written through a symlink: got %q, want %q", got, content)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode of the file outside the session directory changed to %v", info.Mode().Perm())
		}
	}
}

// Pins os.Root containment for every file a new session creates or opens.
// Without it a symlink planted in a predictable session directory lets the
// daemon overwrite any file it can write. Both absolute and relative (../)
// escapes are tried.
func TestSessionFilesRefuseSymlinksLeavingSessionDir(t *testing.T) {
	t.Parallel()
	names := []string{"uuid", "log", "timing", "log.json", "log.json.tmp", "stdin", "stdout", "stderr", "ttyin", "ttyout"}
	for _, name := range names {
		for _, kind := range []string{"absolute", "relative"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				cfg, sessionDir := fixedPathConfig(t)
				if err := os.MkdirAll(sessionDir, 0o750); err != nil {
					t.Fatal(err)
				}
				victim := filepath.Join(filepath.Dir(sessionDir), "victim")
				check := outsideVictim(t, victim, "do not clobber\n")
				target := victim
				if kind == "relative" {
					target = "../victim"
				}
				if err := os.Symlink(target, filepath.Join(sessionDir, name)); err != nil {
					t.Fatal(err)
				}

				session, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
				if name == "timing" {
					// Locked, and therefore opened, by the constructor.
					if err == nil {
						_ = session.Close()
					}
					wantErrContaining(t, err, "path escapes from parent")
					check()
					return
				}
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				t.Cleanup(func() { _ = session.Close() })
				msgs := []*pb.ClientMessage{
					acceptClientMsg(),
					{Type: &pb.ClientMessage_StdinBuf{StdinBuf: ioBuffer("evil")}},
					{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: ioBuffer("evil")}},
					{Type: &pb.ClientMessage_StderrBuf{StderrBuf: ioBuffer("evil")}},
					ttyinMsg("evil"),
					ttyoutMsg("evil"),
					exitClientMsg(),
				}
				for _, msg := range msgs {
					if _, err = session.HandleClientMessage(msg); err != nil {
						break
					}
				}
				check()

				// log.json is replaced by rename, which swaps the link itself
				// for a regular file instead of following it.
				if name == "log.json" {
					info, statErr := os.Lstat(filepath.Join(sessionDir, name))
					if statErr != nil || !info.Mode().IsRegular() {
						t.Errorf("log.json is not a regular file after the session: %v, %v", info, statErr)
					}
					return
				}
				wantErrContaining(t, err, "path escapes from parent")
			})
		}
	}
}

// Pins containment on the resume path, which is reachable by any client holding
// a log_id. Each link leads to a plausible copy of the real file, so only the
// escape itself can cause the refusal. (Stream files are covered by
// TestRestartSessionRefusesSymlinkedStream.)
func TestRestartRefusesSymlinksLeavingSessionDir(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"uuid", "timing", "log.json"} {
		t.Run(name, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			s := resumableSession(t, cfg)
			path := filepath.Join(s.sessionDir, name)
			victim := filepath.Join(t.TempDir(), "victim")
			check := outsideVictim(t, victim, mustRead(t, path))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, path); err != nil {
				t.Fatal(err)
			}

			wantErrContaining(t, restartErr(t, cfg, s.LogID()), "path escapes from parent")
			check()
		})
	}
}

// clientEscapes lists every %{...} escape a client can put text into.
// %{runuid} and %{rungid} take numbers only: see
// TestAnIgnoredEntryReachesNoPath.
var clientEscapes = []struct{ escape, key string }{
	{"user", "submituser"},
	{"uid", "submituid"},
	{"group", "submitgroup"},
	{"gid", "submitgid"},
	{"runuser", "runuser"},
	{"runas_user", "runuser"},
	{"rungroup", "rungroup"},
	{"runas_group", "rungroup"},
	{"hostname", "submithost"},
	{"command", "command"},
	{"command_path", "command"},
}

// Pins "/" neutralisation for each client-fed escape. Without it that one value
// can add directory levels and place a session wherever the client likes.
func TestEveryClientEscapeNeutralisesSlash(t *testing.T) {
	t.Parallel()
	for _, tc := range clientEscapes {
		t.Run(tc.escape, func(t *testing.T) {
			value, component := "a/../../b", "a_.._.._b"
			if tc.escape == "command" {
				// %{command} is the basename, so the only slash that can
				// survive filepath.Base is a value that is nothing but one.
				value, component = "/", "_"
			}
			cfg := securityConfig(t.TempDir())
			cfg.IologDir = "%{LIVEDIR}/d/%{" + tc.escape + "}"
			cfg.IologFile = "f-%{" + tc.escape + "}"

			got, err := buildSessionPath(uuid.NewV4(), cfg, acceptWith(map[string]string{tc.key: value}))
			if err != nil {
				t.Fatalf("buildSessionPath: %v", err)
			}
			want := filepath.Join(cfg.LogDirectory, "d", component, "f-"+component)
			if got != want {
				t.Errorf("path = %q, want %q", got, want)
			}
		})
	}
}

// Pins the ".." refusal for each client-fed escape, in both templates. Without
// it a value of ".." climbs out of the configured iolog_dir.
func TestEveryClientEscapeRejectsDotDot(t *testing.T) {
	t.Parallel()
	for _, tc := range clientEscapes {
		for _, position := range []string{"iolog_dir", "iolog_file"} {
			t.Run(tc.escape+"/"+position, func(t *testing.T) {
				cfg := securityConfig(t.TempDir())
				cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/d", "f"
				if position == "iolog_dir" {
					cfg.IologDir += "/%{" + tc.escape + "}"
				} else {
					cfg.IologFile = "%{" + tc.escape + "}"
				}
				_, err := buildSessionPath(uuid.NewV4(), cfg, acceptWith(map[string]string{tc.key: ".."}))
				wantErrContaining(t, err, "path traversal detected")
			})
		}
	}
}

// Pins single-pass expansion. Without it a client value can name another escape
// and have the server expand it, steering the session into a directory (another
// host's, say) that the template never meant it to reach.
func TestClientEscapeValuesAreNotReExpanded(t *testing.T) {
	t.Parallel()
	// Not a subtest TempDir: its path would carry the escape from the test name.
	base := t.TempDir()
	for _, value := range []string{"%{seq}", "%{hostname}", "%{user}", "%{LIVEDIR}", "%%", "%%{hostname}"} {
		for _, key := range []string{"submituser", "submithost"} {
			t.Run(key+"="+value, func(t *testing.T) {
				cfg := securityConfig(base)
				cfg.IologDir = "%{LIVEDIR}"
				cfg.IologFile = map[string]string{"submituser": "%{user}", "submithost": "%{hostname}"}[key]
				values := map[string]string{"submituser": "alice", "submithost": "otherhost"}
				values[key] = value

				got, err := buildSessionPath(uuid.NewV4(), cfg, acceptWith(values))
				if err != nil {
					t.Fatalf("buildSessionPath: %v", err)
				}
				// Joined by hand: a re-expanded LIVEDIR would be absolute.
				if want := cfg.LogDirectory + "/" + value; got != want {
					t.Errorf("path = %q, want the value left literal: %q", got, want)
				}
			})
		}
	}
}

// Pins the CommandSuspend signal allow-list. Without it the signal string is
// written verbatim into the timing file, so a newline forges replay records.
func TestSuspendSignalOutsideAllowListWritesNothing(t *testing.T) {
	t.Parallel()
	session := startSession(t, securityConfig(t.TempDir()), createTestAcceptMessage())
	suspend := func(signal string) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{
			SuspendEvent: &pb.CommandSuspend{Delay: &pb.TimeSpec{TvSec: 1}, Signal: signal},
		}}
	}
	timing := filepath.Join(session.sessionDir, "timing")
	mustHandle(t, session, suspend("STOP"))
	before := mustRead(t, timing)
	if !strings.Contains(before, "STOP\n") {
		t.Fatalf("control: allowed signal not recorded, timing = %q", before)
	}

	for _, signal := range []string{"STOP\n4 0.000000001 5", "CONT\n", "STOP ", "KILL", "SIGSTOP", "stop", ""} {
		_, err := session.HandleClientMessage(suspend(signal))
		if err == nil || !strings.Contains(err.Error(), "invalid CommandSuspend signal") {
			t.Errorf("signal %q: error = %v, want invalid CommandSuspend signal", signal, err)
		}
		if got := mustRead(t, timing); got != before {
			t.Fatalf("signal %q changed the timing file: %q", signal, got)
		}
	}

	// A refused event must not advance the elapsed clock either.
	final, err := session.HandleClientMessage(exitClientMsg())
	if err != nil {
		t.Fatalf("exit: %v", err)
	}
	if got := final.GetCommitPoint().GetTvSec(); got != 1 {
		t.Errorf("final commit point = %ds, want 1s (only the accepted suspend)", got)
	}
}

// Pins sanitising of every client value in the plaintext log file. Without it
// one field can add records or shift the colon-delimited header, forging who
// ran what in sudoreplay's legacy view.
func TestLogSummaryCannotBeForgedByAnyClientField(t *testing.T) {
	t.Parallel()
	const hostile = "a\r\nFORGED:b"
	tests := []struct {
		field, want string
	}{
		{"submituser", "a??FORGED_b"},
		{"runuser", "a??FORGED_b"},
		{"rungroup", "a??FORGED_b"},
		{"ttyname", "a??FORGED_b"},
		{"submitcwd", "a??FORGED:b"},
		{"command", "a??FORGED:b"},
		{"runargv", "a??FORGED:b"},
	}
	for _, tc := range tests {
		t.Run(tc.field, func(t *testing.T) {
			accept := createTestAcceptMessage()
			if tc.field == "runargv" {
				for _, m := range accept.InfoMsgs {
					if m.GetKey() == "runargv" {
						m.Value = &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"ls", hostile}}}
					}
				}
			} else {
				accept = acceptWith(map[string]string{tc.field: hostile})
			}
			session := startSession(t, securityConfig(t.TempDir()), accept)
			content := mustRead(t, filepath.Join(session.sessionDir, "log"))

			lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
			if len(lines) != 3 || strings.ContainsRune(content, '\r') {
				t.Fatalf("log must be exactly 3 lines with no CR: %q", content)
			}
			if n := strings.Count(lines[0], ":"); n != 6 {
				t.Errorf("header has %d field separators, want 6: %q", n, lines[0])
			}
			if !strings.Contains(content, tc.want) {
				t.Errorf("sanitised value %q missing from log: %q", tc.want, content)
			}
		})
	}
}

// Pins exclusive creation of an XXXXXX leaf. Without it a name collision hands
// two sessions one directory and the second truncates the first's audit trail.
// Reseeding the random source makes the second session draw the first's name.
func TestMkdtempLeafIsNeverShared(t *testing.T) {
	cfg, _ := templateConfig(t, "XXXXXX")

	cryptotest.SetGlobalRandom(t, 1)
	first := startSession(t, cfg, createTestAcceptMessage())
	firstUUID := mustRead(t, filepath.Join(first.sessionDir, "uuid"))

	cryptotest.SetGlobalRandom(t, 1)
	second := startSession(t, cfg, createTestAcceptMessage())

	if first.sessionDir == second.sessionDir {
		t.Fatalf("two sessions share %q", first.sessionDir)
	}
	if got := mustRead(t, filepath.Join(first.sessionDir, "uuid")); got != firstUUID {
		t.Errorf("first session's uuid file was overwritten: %q -> %q", firstUUID, got)
	}
}

// Pins serialised %{seq} allocation. Without it concurrent sessions read the
// same counter, share a directory and overwrite each other.
func TestConcurrentSessionsGetDistinctSequenceNumbers(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	const n = 32
	type result struct {
		seq string
		err error
	}
	start := make(chan struct{})
	results := make(chan result, n)
	for range n {
		go func() {
			<-start
			seq, err := getNextSeq(cfg.LogDirectory, cfg)
			results <- result{seq, err}
		}()
	}
	close(start)

	seen := make(map[string]bool, n)
	for range n {
		r := <-results
		if r.err != nil {
			t.Errorf("getNextSeq: %v", r.err)
			continue
		}
		if seen[r.seq] {
			t.Errorf("sequence %s handed out twice", r.seq)
		}
		seen[r.seq] = true
	}
	if got := mustRead(t, filepath.Join(cfg.LogDirectory, "seq")); got != "00000W\n" {
		t.Errorf("seq file = %q after %d allocations, want %q", got, n, "00000W\n")
	}
}

// Pins the file lock on the seq file, which is what keeps a second process
// sharing the log directory from being handed the same number.
func TestSequenceAllocationWaitsForFileLock(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	f, err := os.OpenFile(filepath.Join(cfg.LogDirectory, "seq"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := getNextSeq(cfg.LogDirectory, cfg)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("allocated while another holder had the seq lock (err=%v)", err)
	case <-time.After(100 * time.Millisecond):
	}
	// The holder writes its number before it lets go, as an allocator does.
	if _, err := f.WriteString("000007\n"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("getNextSeq after unlock: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("getNextSeq did not proceed after the lock was released")
	}
}

// Pins failure at the end of the sequence space (and on unreadable content).
// Without it the counter wraps or resets and new sessions overwrite old ones.
func TestSequenceExhaustionFailsInsteadOfWrapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, content, wantErr string
	}{
		{"last value used", "ZZZZZZ\n", "sequence space exhausted"},
		{"beyond six digits", "1000000\n", "unrecognized sequence file content"},
		{"unreadable content", "??\n", "unrecognized sequence file content"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			cfg.IologDir, cfg.IologFile = "%{LIVEDIR}/s", "%{seq}"
			seqFile := filepath.Join(cfg.LogDirectory, "seq")
			if err := os.WriteFile(seqFile, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			session, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
			if err == nil {
				_ = session.Close()
			}
			wantErrContaining(t, err, tc.wantErr)
			if got := mustRead(t, seqFile); got != tc.content {
				t.Errorf("seq file rewritten to %q", got)
			}
		})
	}

	t.Run("control: one value left", func(t *testing.T) {
		cfg := securityConfig(t.TempDir())
		if err := os.WriteFile(filepath.Join(cfg.LogDirectory, "seq"), []byte("ZZZZZY\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		seq, err := getNextSeq(cfg.LogDirectory, cfg)
		if err != nil || seq != "ZZ/ZZ/ZZ" {
			t.Fatalf("getNextSeq = %q, %v; want ZZ/ZZ/ZZ", seq, err)
		}
	})
}

// Pins the wiring of the password filter into a session's tty streams. Without
// it typed passwords are stored in clear text in ttyin.
func TestSessionMasksTtyinAfterTtyoutPrompt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		output []string
		masked bool
	}{
		{"whole prompt", []string{"Password: "}, true},
		{"split across buffers", []string{"Pass", "word: "}, true},
		{"wrapped in ANSI escapes", []string{"\x1b[1mPass\x1b[0mword\x1b[K: "}, true},
		{"split inside an escape", []string{"Pass\x1b[", "0mword: "}, true},
		{"no prompt", []string{"$ "}, false},
	}
	for _, tc := range tests {
		for _, newline := range []string{"\n", "\r"} {
			t.Run(tc.name+" "+strings.Trim(`"`+newline, `"`), func(t *testing.T) {
				cfg := securityConfig(t.TempDir())
				cfg.PasswordFilter = true
				session := startSession(t, cfg, createTestAcceptMessage())
				for _, out := range tc.output {
					mustHandle(t, session, ttyoutMsg(out))
				}
				// The password itself arrives in two buffers.
				mustHandle(t, session, ttyinMsg("hunt"))
				mustHandle(t, session, ttyinMsg("er2"+newline+"ls"))

				want := "hunter2" + newline + "ls"
				if tc.masked {
					want = "*******" + newline + "ls"
				}
				if got := mustRead(t, filepath.Join(session.sessionDir, "ttyin")); got != want {
					t.Errorf("ttyin = %q, want %q", got, want)
				}
			})
		}
	}
}

// Pins that local_storage.passprompt_regex reaches the session and replaces the
// built-in set. Without it a site's custom prompt is not masked.
func TestSessionUsesConfiguredPasspromptRegex(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	cfg.PasswordFilter = true
	cfg.PassPromptRegex = []string{"unlock code"}
	session := startSession(t, cfg, createTestAcceptMessage())

	mustHandle(t, session, ttyoutMsg("Password: "))
	mustHandle(t, session, ttyinMsg("plain\n"))
	mustHandle(t, session, ttyoutMsg("Enter unlock code: "))
	mustHandle(t, session, ttyinMsg("1234\n"))

	if got, want := mustRead(t, filepath.Join(session.sessionDir, "ttyin")), "plain\n****\n"; got != want {
		t.Errorf("ttyin = %q, want %q", got, want)
	}
}

// Pins that an uncompilable passprompt_regex stops the session. Without it the
// session records with masking silently weaker than the operator asked for.
func TestNewSessionRejectsInvalidPasspromptRegex(t *testing.T) {
	t.Parallel()
	cfg := securityConfig(t.TempDir())
	cfg.PasswordFilter = true
	cfg.PassPromptRegex = []string{"unlock code", "[unterminated"}

	session, err := NewSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err == nil {
		_ = session.Close()
		t.Fatal("NewSession accepted an uncompilable passprompt_regex")
	}
	if _, ok := errors.AsType[*syntax.Error](err); !ok {
		t.Errorf("error = %v, want one wrapping *syntax.Error", err)
	}
}
