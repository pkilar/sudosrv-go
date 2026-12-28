// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/sendlog_replay_test.go

//go:build unix

package connection

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// replayedLog is a stored I/O log of one of the shapes sudo has written, and
// what the record of its replay must hold.
type replayedLog struct {
	file, content string
	// tty is the terminal the log names, "" where it names none.
	tty string
}

func replayedLogs() map[string]replayedLog {
	return map[string]replayedLog{
		// sudo wrote no "source" before 1.9.15.
		"log.json without a source": {file: "log.json", content: `{
  "submituser": "alice", "submithost": "h1", "runuser": "root", "command": "/bin/ls",
  "lines": 24, "columns": 80, "submitcwd": "/tmp",
  "timestamp": {
    "seconds": 1700000000,
    "nanoseconds": 0
  }
}
`},
		"legacy log": {file: "log", tty: "/dev/pts/0",
			content: "1700000000:alice:root:wheel:/dev/pts/0:24:80\n/home/alice\n/bin/ls -l\n"},
		// The oldest logs hold no terminal size, which sudo_sendlog sends as 0.
		"legacy log without a size": {file: "log", tty: "/dev/pts/0",
			content: "1300000000:alice:root::/dev/pts/0\n/home/alice\n/bin/ls\n"},
	}
}

// sudo_sendlog, which ships with sudo, sends an info key with no value for what
// the log it replays lacks, and a terminal size of 0 for a log that has none.
func TestSudoSendlogReplaysOldLogs(t *testing.T) {
	sendlog, err := exec.LookPath("sudo_sendlog")
	if err != nil {
		t.Skip("sudo_sendlog is not installed; TestIgnoredInfoEntriesAreStoredAsAbsent sends the same messages")
	}
	for shape, log := range replayedLogs() {
		source := t.TempDir()
		for name, content := range map[string]string{log.file: log.content, "timing": "4 0.100000 3\n", "ttyout": "ok\n"} {
			if err := os.WriteFile(filepath.Join(source, name), []byte(content), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}
		for kind, args := range map[string][]string{"io": nil, "accept": {"-A"}, "reject": {"-R", "nope"}} {
			t.Run(shape+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				addr, served := sendlogServer(t, dir)
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					t.Fatalf("SplitHostPort: %v", err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				args := append(append([]string{"-h", host, "-p", port}, args...), source)
				out, err := exec.CommandContext(ctx, sendlog, args...).CombinedOutput()
				if err != nil || strings.Contains(string(out), "error message received") {
					t.Fatalf("sudo_sendlog: %v, output %q", err, out)
				}
				<-served

				path := oneRecord(t, dir)
				record, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read log.json: %v", err)
				}
				want := map[string]any{"command": "/bin/ls", "submituser": "alice", "source": nil}
				if log.tty != "" {
					want["ttyname"] = log.tty
				}
				if kind == "io" {
					want["lines"], want["columns"] = 24.0, 80.0
					if log.tty == "" {
						want["ttyname"] = "unknown"
					}
					requireReplayable(t, dir, filepath.Dir(path))
				}
				requireMembers(t, record, want)
				requireListed(t, path)
			})
		}
	}
}

// requireReplayable asserts that sudoreplay lists the session below logDir and
// plays its output back.
func requireReplayable(t *testing.T, logDir, sessionDir string) {
	t.Helper()
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Log("sudoreplay is not installed: the session was not replayed")
		return
	}
	list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", logDir, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(list), "TSID=") {
		t.Errorf("sudoreplay -l: %v, output %q, want the session listed", err, list)
	}
	replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
		"-d", filepath.Dir(sessionDir), filepath.Base(sessionDir)).CombinedOutput()
	if err != nil || !strings.Contains(string(replayed), "ok") {
		t.Errorf("sudoreplay cannot replay the session: %v, output %q", err, replayed)
	}
}

// sendlogServer is a local-mode server with the server_id that sudo_sendlog
// requires of a ServerHello.
func sendlogServer(t *testing.T, logDir string) (string, <-chan struct{}) {
	t.Helper()
	cfg := localRejectConfig(logDir)
	cfg.Server.ServerID = "test"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	// Signalled once all a connection carried has been handled.
	served := make(chan struct{}, 1)
	wg.Go(func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		NewHandler(conn, cfg).Handle()
		served <- struct{}{}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), served
}
