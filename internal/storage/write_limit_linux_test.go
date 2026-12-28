package storage

import (
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
)

const fileLimitCaseEnv = "SUDOSRV_FILE_LIMIT_CASE"

// limitFileSize makes every write past size fail with EFBIG, in this process.
// It is called only in a re-executed child.
func limitFileSize(t *testing.T, size int64) (restore func()) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	limit := old
	limit.Cur = uint64(size)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
	}
}

// Real write failures, as a full disk or a quota produces them, at each place a
// session writes.
func TestWriteFailureIsNeverAcknowledged(t *testing.T) {
	cases := map[string]struct {
		compress bool
		run      func(t *testing.T, s *Session)
	}{
		"stream data": {run: func(t *testing.T, s *Session) {
			defer limitFileSize(t, 1024)()
			resp, err := s.HandleClientMessage(outputMsg(strings.Repeat("x", 4096)))
			if !errors.Is(err, syscall.EFBIG) || resp != nil {
				t.Fatalf("got response %v, error %v", resp, err)
			}
		}},
		"compressed stream data": {compress: true, run: func(t *testing.T, s *Session) {
			// The stream is made far larger than timing, so that the limit
			// stops the stream write and nothing else.
			noise := make([]byte, 32<<10)
			_, _ = rand.Read(noise) // never fails
			send(t, s, outputMsg(string(noise)))
			defer limitFileSize(t, statFile(t, s.sessionDir, "ttyout").Size())()
			resp, err := s.HandleClientMessage(outputMsg("more"))
			if !errors.Is(err, syscall.EFBIG) || resp != nil {
				t.Fatalf("got response %v, error %v", resp, err)
			}
		}},
		"gzip trailer at exit": {compress: true, run: func(t *testing.T, s *Session) {
			// The stream is made far larger than log.json, so that the limit
			// stops the trailer and nothing else.
			noise := make([]byte, 32<<10)
			_, _ = rand.Read(noise) // never fails
			send(t, s, outputMsg(string(noise)))
			defer limitFileSize(t, statFile(t, s.sessionDir, "ttyout").Size())()
			resp, err := s.HandleClientMessage(exitClientMsg())
			if !errors.Is(err, syscall.EFBIG) || resp != nil {
				t.Fatalf("got response %v, error %v", resp, err)
			}
		}},
		"log.json at exit": {run: func(t *testing.T, s *Session) {
			defer limitFileSize(t, 64)()
			resp, err := s.HandleClientMessage(exitClientMsg())
			if !errors.Is(err, syscall.EFBIG) || resp != nil {
				t.Fatalf("got response %v, error %v", resp, err)
			}
		}},
		"event record": {run: func(t *testing.T, s *Session) {
			defer limitFileSize(t, 16)()
			resp, err := s.HandleClientMessage(alertClientMsg("r"))
			if !errors.Is(err, syscall.EFBIG) || resp != nil {
				t.Fatalf("got response %v, error %v", resp, err)
			}
		}},
	}

	if name := os.Getenv(fileLimitCaseEnv); name != "" {
		tc := cases[name]
		cfg := eventTestConfig(t)
		cfg.Compress = tc.compress
		s := startSession(t, cfg, createTestAcceptMessage())
		send(t, s, outputMsg("stored"))
		tc.run(t, s)
		// The limit is lifted again, so only the latch refuses these.
		assertSessionStopped(t, s)
		assertIncomplete(t, s.sessionDir)
		return
	}

	for name := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWriteFailureIsNeverAcknowledged$", "-test.v")
			cmd.Env = append(os.Environ(), fileLimitCaseEnv+"="+name)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "--- PASS: TestWriteFailureIsNeverAcknowledged") {
				t.Fatalf("child: %v\n%s", err, out)
			}
		})
	}
}
