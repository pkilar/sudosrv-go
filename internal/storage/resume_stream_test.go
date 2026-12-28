package storage

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

var allStreams = []string{"ttyin", "ttyout", "stdin", "stdout", "stderr"}

// gzipOutput is what "gzip -c" writes to a pipe: a plain session's output that
// looks exactly like a compressed stream.
func gzipOutput(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := io.WriteString(w, "payload"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.String()
	if !strings.HasPrefix(data, string(gzipHeader)) {
		t.Fatalf("not the header the server looks for: %q", data[:len(gzipHeader)])
	}
	return data
}

// recordSession records msgs, 1ns each, and leaves the session interrupted.
func recordSession(t *testing.T, cfg *config.LocalStorageConfig, msgs ...*pb.ClientMessage) *Session {
	t.Helper()
	s := startSession(t, cfg, createTestAcceptMessage())
	for _, msg := range msgs {
		send(t, s, msg)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s
}

// forgetCompression turns a session into one stored before log.json recorded
// whether its streams are compressed.
func forgetCompression(t *testing.T, dir string, replacement any) {
	t.Helper()
	meta := readLogJSON(t, dir)
	delete(meta, compressedKey)
	if replacement != nil {
		meta[compressedKey] = replacement
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileLogJSON), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPlainSessionThatStartsLikeGzipResumes(t *testing.T) {
	for _, stream := range allStreams {
		t.Run(stream, func(t *testing.T) {
			cfg := eventTestConfig(t)
			data := gzipOutput(t)
			s := recordSession(t, cfg, ioMsg(stream, 1, data))

			r := resumeSession(t, cfg, s.LogID(), 1)
			send(t, r, ioMsg(stream, 1, "next"))
			if got := mustRead(t, filepath.Join(s.sessionDir, stream)); got != data+"next" {
				t.Errorf("%s = %q", stream, got)
			}
		})
	}
}

func TestSessionRecordsWhetherItIsCompressed(t *testing.T) {
	for _, compress := range []bool{false, true} {
		cfg := eventTestConfig(t)
		cfg.Compress = compress
		accept := createTestAcceptMessage()
		// A client's value under the server's name does not stand.
		accept.InfoMsgs = append(accept.InfoMsgs, strInfoMsg(compressedKey, "no"))
		s := startSession(t, cfg, accept)
		send(t, s, exitClientMsg())
		if got := readLogJSON(t, s.sessionDir)[compressedKey]; got != compress {
			t.Errorf("compress %v: log.json %s = %#v", compress, compressedKey, got)
		}
	}
}

// With no data in any stream there is no header to find, so only the record can
// say that the session cannot be appended to.
func TestSessionRecordedCompressedIsNotResumedAsPlain(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.Compress = true
	s := recordSession(t, cfg)
	for _, name := range []string{"ttyout", "stdout", "stderr"} {
		if err := os.Truncate(filepath.Join(s.sessionDir, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	plain := *cfg
	plain.Compress = false
	err := mustRefuseRestart(t, &plain, s.LogID(), s.sessionDir, &pb.TimeSpec{})
	if !strings.Contains(err.Error(), "compressed") {
		t.Errorf("error = %v", err)
	}
}

// A session without the member is judged by its streams, as before. So is one
// whose member is not a boolean, which only a client could have put there.
func TestSessionWithoutACompressionRecordIsJudgedByItsStreams(t *testing.T) {
	for name, member := range map[string]any{"absent": nil, "a client's string": "false", "a client's number": 0} {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			plain := recordSession(t, cfg, ioMsg("ttyout", 1, "0123456789"))
			forgetCompression(t, plain.sessionDir, member)
			resumeSession(t, cfg, plain.LogID(), 1)

			looksCompressed := recordSession(t, cfg, ioMsg("ttyout", 1, gzipOutput(t)))
			forgetCompression(t, looksCompressed.sessionDir, member)
			mustRefuseRestart(t, cfg, looksCompressed.LogID(), looksCompressed.sessionDir, &pb.TimeSpec{TvNsec: 1})

			compressedCfg := eventTestConfig(t)
			compressedCfg.Compress = true
			compressed := recordSession(t, compressedCfg, ioMsg("ttyout", 1, "0123456789"))
			forgetCompression(t, compressed.sessionDir, member)
			compressedCfg.Compress = false
			mustRefuseRestart(t, compressedCfg, compressed.LogID(), compressed.sessionDir, &pb.TimeSpec{TvNsec: 1})
		})
	}
}

func TestRestartOverAShortStreamIsRefused(t *testing.T) {
	for _, stream := range allStreams {
		for name, size := range map[string]int64{"emptied": 0, "one byte short": 9} {
			t.Run(stream+"/"+name, func(t *testing.T) {
				cfg := eventTestConfig(t)
				s := recordSession(t, cfg, ioMsg("ttyout", 1, "$ "), ioMsg(stream, 1, "0123456789"))
				if stream == "ttyout" {
					size += 2 // the record before
				}
				if err := os.Truncate(filepath.Join(s.sessionDir, stream), size); err != nil {
					t.Fatal(err)
				}
				err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 2})
				if !strings.Contains(err.Error(), stream+" holds") {
					t.Errorf("error = %v", err)
				}
				// The refusal let go of the session: resuming before the
				// damage still works, and leaves no hole.
				r := resumeSession(t, cfg, s.LogID(), 1)
				send(t, r, ioMsg(stream, 1, "next"))
				if got := mustRead(t, filepath.Join(s.sessionDir, stream)); strings.Contains(got, "\x00") || !strings.HasSuffix(got, "next") {
					t.Errorf("%s = %q", stream, got)
				}
			})
		}
	}
}

// Only what lies before the resume point has to be there.
func TestRestartWhenOnlyDataPastTheResumePointIsLost(t *testing.T) {
	cfg := eventTestConfig(t)
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "kept"), ioMsg("ttyout", 1, "lost"))
	path := filepath.Join(s.sessionDir, "ttyout")
	if err := os.Truncate(path, int64(len("kept"))); err != nil {
		t.Fatal(err)
	}
	r := resumeSession(t, cfg, s.LogID(), 1)
	send(t, r, ioMsg("ttyout", 1, "next"))
	if got := mustRead(t, path); got != "keptnext" {
		t.Errorf("ttyout = %q", got)
	}
}

func TestSudoreplayReadsSessionsThatRecordCompression(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	for name, compress := range map[string]bool{"plain": false, "compressed": true} {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			cfg.Compress = compress
			s := startSession(t, cfg, createTestAcceptMessage())
			send(t, s, outputMsg("shown-output"))
			send(t, s, exitClientMsg())

			listed, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
			if err != nil || !bytes.Contains(listed, []byte("COMMAND=")) {
				t.Fatalf("sudoreplay -l: %v\n%s", err, listed)
			}
			replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
				"-d", filepath.Dir(s.sessionDir), filepath.Base(s.sessionDir)).CombinedOutput()
			if err != nil || !bytes.Contains(replayed, []byte("shown-output")) {
				t.Errorf("sudoreplay: %v\n%s", err, replayed)
			}
		})
	}
}
