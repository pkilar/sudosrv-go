package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

func ioMsg(stream string, nsec int32, data string) *pb.ClientMessage {
	b := &pb.IoBuffer{Delay: &pb.TimeSpec{TvNsec: nsec}, Data: []byte(data)}
	switch stream {
	case "ttyin":
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: b}}
	case "stdin":
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: b}}
	case "stdout":
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: b}}
	case "stderr":
		return &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: b}}
	default:
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: b}}
	}
}

func winsizeMsg(nsec int32) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{
		Delay: &pb.TimeSpec{TvNsec: nsec}, Rows: 24, Cols: 80,
	}}}
}

func suspendMsg(nsec int32) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{
		Delay: &pb.TimeSpec{TvNsec: nsec}, Signal: "TSTP",
	}}}
}

// longRecording is an interrupted session with one record of every stream after
// its first, which ends at 1ns.
func longRecording(t *testing.T, cfg *config.LocalStorageConfig) *Session {
	t.Helper()
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, ioMsg("ttyout", 1, "AAAA\n"))
	send(t, s, ioMsg("ttyout", 2, strings.Repeat("B", 1000)))
	for _, stream := range []string{"ttyin", "stdin", "stdout", "stderr"} {
		send(t, s, ioMsg(stream, 1, "old "+stream+"\n"))
	}
	send(t, s, ioMsg("ttyout", 3, "CCCC\n"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s
}

// resumeAtFirstRecord resumes a longRecording after its first record.
func resumeAtFirstRecord(t *testing.T, cfg *config.LocalStorageConfig, logID string) *Session {
	t.Helper()
	s, err := NewRestartSession(t.Context(), restartAtOneNanosecond(logID), cfg)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func cutFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "*"+cutSuffix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestResumedSessionHoldsNothingPastTheResumePoint(t *testing.T) {
	cfg := eventTestConfig(t)
	s := longRecording(t, cfg)
	dir := s.sessionDir
	before := snapshotDir(t, dir)

	resumed := resumeAtFirstRecord(t, cfg, s.LogID())
	defer func() { _ = resumed.Close() }()
	send(t, resumed, ioMsg("ttyout", 9, "x"))
	send(t, resumed, exitClientMsg())

	want := map[string]string{
		fileTiming: "4 0.000000001 5\n4 0.000000009 1\n",
		"ttyout":   "AAAA\nx",
		"ttyin":    "", "stdin": "", "stdout": "", "stderr": "",
	}
	for name, content := range want {
		if got := mustRead(t, filepath.Join(dir, name)); got != content {
			t.Errorf("%s = %q, want %q", name, got, content)
		}
	}
	// What was cut is all still there.
	kept := map[string]string{
		fileTiming: strings.TrimPrefix(before[fileTiming], "4 0.000000001 5\n"),
		"ttyout":   strings.TrimPrefix(before["ttyout"], "AAAA\n"),
		"ttyin":    before["ttyin"],
		"stdin":    before["stdin"],
		"stdout":   before["stdout"],
		"stderr":   before["stderr"],
	}
	for name, content := range kept {
		if got := mustRead(t, filepath.Join(dir, name+cutSuffix+"1")); got != content {
			t.Errorf("%s%s1 = %q, want %q", name, cutSuffix, got, content)
		}
	}
	assertSudoreplayReads(t, cfg.LogDirectory, dir, "AAAA\nx")
}

func TestEveryTranscriptMessageCutsBeforeItIsWritten(t *testing.T) {
	first := map[string]*pb.ClientMessage{
		"ttyin":       ioMsg("ttyin", 9, "n"),
		"ttyout":      ioMsg("ttyout", 9, "n"),
		"stdin":       ioMsg("stdin", 9, "n"),
		"stdout":      ioMsg("stdout", 9, "n"),
		"stderr":      ioMsg("stderr", 9, "n"),
		"window size": winsizeMsg(9),
		"suspend":     suspendMsg(9),
	}
	for name, msg := range first {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := longRecording(t, cfg)
			resumed := resumeAtFirstRecord(t, cfg, s.LogID())
			defer func() { _ = resumed.Close() }()
			send(t, resumed, msg)

			timing := mustRead(t, filepath.Join(s.sessionDir, fileTiming))
			lines := strings.Split(strings.TrimSuffix(timing, "\n"), "\n")
			if len(lines) != 2 || lines[0] != "4 0.000000001 5" || !strings.Contains(lines[1], " 0.000000009 ") {
				t.Errorf("timing = %q", timing)
			}
			if got := mustRead(t, filepath.Join(s.sessionDir, "ttyout")); strings.Contains(got, "B") {
				t.Errorf("ttyout still holds %d bytes", len(got))
			}
		})
	}
}

// A restart that is followed by no I/O removes nothing: the log_id is visible
// to more than the client that owns the session.
func TestRestartWithoutIOCutsNothing(t *testing.T) {
	then := map[string][]*pb.ClientMessage{
		"disconnect": nil,
		"alert":      {alertClientMsg("r")},
		"exit":       {exitClientMsg()},
	}
	for name, msgs := range then {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := longRecording(t, cfg)
			before := snapshotDir(t, s.sessionDir)

			resumed := resumeAtFirstRecord(t, cfg, s.LogID())
			for _, msg := range msgs {
				send(t, resumed, msg)
			}
			if err := resumed.Close(); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{fileTiming, "ttyout", "ttyin", "stdin", "stdout", "stderr"} {
				if got := mustRead(t, filepath.Join(s.sessionDir, file)); got != before[file] {
					t.Errorf("%s changed to %q", file, got)
				}
			}
			if got := cutFiles(t, s.sessionDir); len(got) != 0 {
				t.Errorf("cut files: %v", got)
			}
		})
	}
}

func TestRepeatedResumesKeepEveryCut(t *testing.T) {
	cfg := eventTestConfig(t)
	s := longRecording(t, cfg)
	dir := s.sessionDir
	original := mustRead(t, filepath.Join(dir, "ttyout"))

	// From the very start, then again.
	resumed, err := resumeAt(t, cfg, s.LogID(), &pb.TimeSpec{})
	if err != nil {
		t.Fatal(err)
	}
	send(t, resumed, ioMsg("ttyout", 1, "second"))
	if err := resumed.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, err = resumeAt(t, cfg, s.LogID(), &pb.TimeSpec{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resumed.Close() }()
	send(t, resumed, ioMsg("ttyout", 1, "3rd"))

	for name, want := range map[string]string{"ttyout": "3rd", "ttyout.cut1": original, "ttyout.cut2": "second"} {
		if got := mustRead(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func appendRaw(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(data)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

// A crash can leave a record half written.
func TestResumeAfterATornTimingRecord(t *testing.T) {
	const whole = "4 0.000000001 5\n"
	t.Run("past the resume point", func(t *testing.T) {
		cfg := eventTestConfig(t)
		s := recording(t, cfg)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		timing := filepath.Join(s.sessionDir, fileTiming)
		stored := mustRead(t, timing)
		appendRaw(t, timing, "4 0.0000")

		resumed, err := resumeAt(t, cfg, s.LogID(), &pb.TimeSpec{TvSec: 2})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resumed.Close() }()
		send(t, resumed, ioMsg("ttyout", 7, "n"))
		if got, want := mustRead(t, timing), stored+"4 0.000000007 1\n"; got != want {
			t.Errorf("timing = %q, want %q", got, want)
		}
	})
	t.Run("at the resume point", func(t *testing.T) {
		cfg := eventTestConfig(t)
		s := startSession(t, cfg, createTestAcceptMessage())
		send(t, s, ioMsg("ttyout", 1, "AAAA\n"))
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		timing := filepath.Join(s.sessionDir, fileTiming)
		if got := mustRead(t, timing); got != whole {
			t.Fatalf("timing = %q", got)
		}
		appendRaw(t, timing, "4 0.000000001 1")

		// 2ns is reached only by counting the unfinished line.
		err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 2})
		if !errors.Is(err, errResumePointMisaligned) {
			t.Errorf("err = %v, want errResumePointMisaligned", err)
		}
	})
}

// timing is cut first, so a crash between the files leaves stream data that
// nothing refers to, which the next resume cuts.
func TestResumeAfterACutThatDidNotFinish(t *testing.T) {
	cfg := eventTestConfig(t)
	s := longRecording(t, cfg)
	if err := os.Truncate(filepath.Join(s.sessionDir, fileTiming), int64(len("4 0.000000001 5\n"))); err != nil {
		t.Fatal(err)
	}
	resumed := resumeAtFirstRecord(t, cfg, s.LogID())
	defer func() { _ = resumed.Close() }()
	send(t, resumed, ioMsg("ttyout", 9, "x"))
	if got := mustRead(t, filepath.Join(s.sessionDir, "ttyout")); got != "AAAA\nx" {
		t.Errorf("ttyout = %q", got)
	}
}

func TestNothingIsCutWhenItCannotBeKept(t *testing.T) {
	cfg := eventTestConfig(t)
	s := longRecording(t, cfg)
	before := snapshotDir(t, s.sessionDir)
	resumed := resumeAtFirstRecord(t, cfg, s.LogID())
	defer func() { _ = resumed.Close() }()

	ttyout := filepath.Join(s.sessionDir, "ttyout")
	if err := os.Chmod(ttyout, 0o200); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(ttyout); err == nil {
		t.Skip("file permissions are not enforced for this user")
	}

	resp, err := resumed.HandleClientMessage(ioMsg("ttyout", 9, "x"))
	if !errors.Is(err, fs.ErrPermission) || resp != nil {
		t.Fatalf("got response %v, error %v; want no response and EACCES", resp, err)
	}
	assertSessionStopped(t, resumed)
	if err := os.Chmod(ttyout, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{fileTiming, "ttyout", "ttyin"} {
		if got := mustRead(t, filepath.Join(s.sessionDir, file)); got != before[file] {
			t.Errorf("%s changed to %q", file, got)
		}
	}
}

// Offsets count uncompressed bytes, so a compressed stream can be neither cut
// nor appended to, whatever the current setting says.
func TestCompressedStreamsAreNeverCut(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.Compress = true
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, ioMsg("ttyout", 1, strings.Repeat("A", 4096)))
	send(t, s, ioMsg("ttyout", 1, strings.Repeat("B", 4096)))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, compress := range []bool{true, false} {
		restartCfg := *cfg
		restartCfg.Compress = compress
		for _, point := range []*pb.TimeSpec{{}, {TvNsec: 1}} {
			err := mustRefuseRestart(t, &restartCfg, s.LogID(), s.sessionDir, point)
			wantErrContaining(t, err, "compressed")
		}
	}
}

// Only a stream that begins the way a compressed one does is taken for one.
func TestOutputThatIsAGzipFileCanBeResumed(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	// A .gz file as gzip(1) writes it, with a name and a modification time.
	send(t, s, ioMsg("stdout", 1, "\x1f\x8b\x08\x08\x01\x02\x03\x04rest"))
	resumed := restartAfter(t, cfg, s)
	send(t, resumed, ioMsg("stdout", 2, "more"))
}

func TestNewSessionInReusedDirectoryDropsOldCuts(t *testing.T) {
	cfg, sessionDir := fixedPathConfig(t)
	first := startSession(t, cfg, createTestAcceptMessage())
	send(t, first, ioMsg("ttyout", 1, "A"))
	send(t, first, ioMsg("ttyout", 1, "B"))
	resumed := restartAfter(t, cfg, first)
	send(t, resumed, ioMsg("ttyout", 1, "C"))
	if err := resumed.Close(); err != nil {
		t.Fatal(err)
	}
	if len(cutFiles(t, sessionDir)) == 0 {
		t.Fatal("nothing was cut")
	}

	startSession(t, cfg, createTestAcceptMessage())
	if got := cutFiles(t, sessionDir); len(got) != 0 {
		t.Errorf("new session starts with %v", got)
	}
}
