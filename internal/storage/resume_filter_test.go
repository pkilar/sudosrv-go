package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

func filteringConfig(t *testing.T) *config.LocalStorageConfig {
	t.Helper()
	cfg := eventTestConfig(t)
	cfg.PasswordFilter = true
	return cfg
}

// resumedAfter records msgs, each taking 1ns, and resumes the session after
// the first keep of them.
func resumedAfter(t *testing.T, cfg *config.LocalStorageConfig, keep int32, msgs ...*pb.ClientMessage) *Session {
	t.Helper()
	s := startSession(t, cfg, createTestAcceptMessage())
	for _, msg := range msgs {
		send(t, s, msg)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return resumeSession(t, cfg, s.LogID(), keep)
}

func resumeSession(t *testing.T, cfg *config.LocalStorageConfig, logID string, nsec int32) *Session {
	t.Helper()
	s, err := resumeAt(t, cfg, logID, &pb.TimeSpec{TvNsec: nsec})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// typed sends input to s and returns what was stored for it.
func typed(t *testing.T, s *Session, input string) string {
	t.Helper()
	path := filepath.Join(s.sessionDir, "ttyin")
	// The first input of a resumed session also cuts the file at the resume
	// point, so what is new is what follows the data timing kept.
	send(t, s, ioMsg("ttyin", 1, input))
	stored := mustRead(t, path)
	if len(stored) < len(input) {
		t.Fatalf("ttyin = %q, shorter than the input", stored)
	}
	return stored[len(stored)-len(input):]
}

func out(data string) *pb.ClientMessage { return ioMsg("ttyout", 1, data) }
func in(data string) *pb.ClientMessage  { return ioMsg("ttyin", 1, data) }

func TestResumedSessionMasksWhatItWouldHaveMasked(t *testing.T) {
	const secret, masked = "hunter2\n", "*******\n"
	tests := map[string]struct {
		recorded []*pb.ClientMessage
		keep     int32
		resent   []*pb.ClientMessage // before the input
		want     string
	}{
		"prompt before, password after": {
			recorded: []*pb.ClientMessage{out("Password: "), in(secret)}, keep: 1, want: masked,
		},
		"password partly typed before": {
			recorded: []*pb.ClientMessage{out("Password: "), in("hun"), in("ter2\n")}, keep: 2, want: masked,
		},
		"prompt split across the resume point": {
			recorded: []*pb.ClientMessage{out("Pass"), out("word: "), in(secret)}, keep: 1,
			resent: []*pb.ClientMessage{out("word: ")}, want: masked,
		},
		"output long after the prompt": {
			recorded: []*pb.ClientMessage{out("Password: "), out(strings.Repeat(".", 4096)), in(secret)}, keep: 2, want: masked,
		},
		"input without a newline keeps it armed": {
			recorded: []*pb.ClientMessage{out("Password: "), in("a"), out("*"), in(secret)}, keep: 3, want: masked,
		},
		"prompt redrawn with escapes": {
			recorded: []*pb.ClientMessage{out("Pass\x1b[Kword: "), in(secret)}, keep: 1, want: masked,
		},
		"prompt answered before": {
			recorded: []*pb.ClientMessage{out("Password: "), in("s3cret\n"), out("$ ")}, keep: 3, want: secret,
		},
		"prompt answered with a carriage return": {
			recorded: []*pb.ClientMessage{out("Password: "), in("s3cret\r")}, keep: 2, want: secret,
		},
		"no prompt": {
			recorded: []*pb.ClientMessage{out("$ "), in("ls\n")}, keep: 2, want: secret,
		},
		"prompt only after the resume point": {
			recorded: []*pb.ClientMessage{out("$ "), out("Password: ")}, keep: 1, want: secret,
		},
		"window size and suspend between": {
			recorded: []*pb.ClientMessage{out("Password: "), winsizeMsg(1), suspendMsg(1), in(secret)}, keep: 3, want: masked,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := resumedAfter(t, filteringConfig(t), tc.keep, tc.recorded...)
			for _, msg := range tc.resent {
				send(t, s, msg)
			}
			if got := typed(t, s, secret); got != tc.want {
				t.Errorf("stored %q, want %q", got, tc.want)
			}
		})
	}
}

// The state has to survive being resumed again, whether or not anything was
// sent in between.
func TestPasswordPromptSurvivesRepeatedResumes(t *testing.T) {
	cfg := filteringConfig(t)
	s := resumedAfter(t, cfg, 1, out("Password: "), in("hunter2\n"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = resumeSession(t, cfg, s.LogID(), 1)
	send(t, s, in("hun"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = resumeSession(t, cfg, s.LogID(), 2)
	if got := typed(t, s, "ter2\n"); got != "****\n" {
		t.Errorf("stored %q", got)
	}
	if got := mustRead(t, filepath.Join(s.sessionDir, "ttyin")); got != "***"+"****\n" {
		t.Errorf("ttyin = %q", got)
	}
}

func TestResumeArmsTheFilterWhenTheRecordingCannotBeRead(t *testing.T) {
	spoil := map[string]func(t *testing.T, dir string){
		"output shorter than timing says": func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, "ttyout"), 1); err != nil {
				t.Fatal(err)
			}
		},
		"input shorter than timing says": func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, "ttyin"), 0); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range spoil {
		t.Run(name, func(t *testing.T) {
			cfg := filteringConfig(t)
			s := startSession(t, cfg, createTestAcceptMessage())
			send(t, s, out("$ "))
			send(t, s, in("ls\n"))
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			damage(t, s.sessionDir)

			s = resumeSession(t, cfg, s.LogID(), 2)
			if !s.passwordFilter.IsFiltering() {
				t.Fatal("filter is not armed")
			}
		})
	}
}

// The restart reads more than the filter does today, so these are reachable
// only by calling it directly.
func TestPrimeLeavesTheFilterArmedOnAnyFailure(t *testing.T) {
	const prompt = "4 0.000000001 3\n"
	tests := map[string]struct{ timing, ttyout string }{
		"stream missing":   {timing: prompt},
		"stream short":     {timing: prompt, ttyout: "a"},
		"no byte count":    {timing: "4 0.000000001\n"},
		"bad byte count":   {timing: "4 0.000000001 -3\n", ttyout: "abc"},
		"bad marker":       {timing: "x 0.000000001 3\n"},
		"garbage":          {timing: "garbage\n"},
		"line beyond size": {timing: "7 0.000000001 " + strings.Repeat("x", 1<<17) + "\n"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, content := range map[string]string{fileTiming: tc.timing, "ttyout": tc.ttyout} {
				if content == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()

			filter := NewPasswordFilter()
			if _, err := filter.prime(t.Context(), root, int64(len(tc.timing))); err == nil {
				t.Error("no error")
			}
			if !filter.IsFiltering() {
				t.Error("filter is not armed")
			}
		})
	}
}

func TestResumeWithoutPasswordFilterStoresInput(t *testing.T) {
	cfg := filteringConfig(t)
	cfg.PasswordFilter = false
	s := resumedAfter(t, cfg, 1, out("Password: "))
	if got := typed(t, s, "hunter2\n"); got != "hunter2\n" {
		t.Errorf("stored %q", got)
	}
}

// A compressed session cannot be resumed, so there is no unmasked way into it.
func TestCompressedSessionCannotBeResumedToStoreAPassword(t *testing.T) {
	cfg := filteringConfig(t)
	cfg.Compress = true
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, out("Password: "))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, compress := range []bool{true, false} {
		restartCfg := *cfg
		restartCfg.Compress = compress
		mustRefuseRestart(t, &restartCfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 1})
	}
}
