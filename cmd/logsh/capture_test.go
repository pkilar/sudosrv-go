// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/logsh/capture_test.go
package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"sudosrv/internal/logshell"
)

// A forced command with no terminal is recorded stream by stream unless a route
// with record: false matched it. The log server is unreachable, so what each session recorded is
// left in its journal for the test to read.
func TestForcedCommandStreamsAreRecordedUnlessTheRouteSaysNot(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadServer := ln.Addr().String()
	_ = ln.Close()

	const typed = "typed-at-the-client\n"
	for name, test := range map[string]struct {
		original string
		recorded bool
	}{
		"unmatched command":           {"cat", true},
		"route name followed by more": {"internal-sftp; cat", true},
		"matched exec route":          {"rsync --server", true},
		"matched command route":       {"git-upload-pack repo", true},
		"exec route set aside":        {"internal-sftp", false},
		"command route set aside":     {"git-receive-pack repo", false},
	} {
		t.Run(name, func(t *testing.T) {
			// Each waits out the journal's delivery retries.
			t.Parallel()
			dir := t.TempDir()
			journal := filepath.Join(dir, "spool")
			echo := filepath.Join(dir, "echo-stdin")
			if err := os.WriteFile(echo, []byte("#!/bin/sh\nexec cat\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(dir, "logsh.yaml")
			cfg := "record_users: [\"" + strconv.Itoa(os.Getuid()) + "\"]\n" +
				"nested_sessions: record\n" +
				"shells:\n  sh: /bin/sh\n" +
				"server:\n  log_servers: [\"" + deadServer + "\"]\n  journal_directory: " + journal + "\n" +
				"force_command:\n  shell: /bin/sh\n  routes:\n" +
				"    internal-sftp:\n      exec: [/bin/cat]\n      record: false\n" +
				"    rsync:\n      exec: [/bin/cat]\n" +
				"    git-upload-pack:\n      command: " + echo + "\n" +
				"    git-receive-pack:\n      command: " + echo + "\n      record: false\n"
			if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(os.Args[0], "-test.run=^TestForcedCommandRoutesHelperProcess$")
			cmd.Env = append(os.Environ(),
				"LOGSH_WANT_FORCECOMMAND_HELPER=1",
				"LOGSH_FORCECOMMAND_HELPER_CONFIG="+cfgPath,
				"SSH_ORIGINAL_COMMAND="+test.original,
				"SSH_USER_AUTH=",
				logshell.LogshSessionEnv+"=",
			)
			cmd.Stdin = strings.NewReader(typed)
			var stdout bytes.Buffer
			cmd.Stdout = &stdout
			if err := cmd.Run(); err != nil {
				t.Fatalf("forced command: %v", err)
			}
			if stdout.String() != typed {
				t.Errorf("client received %q, want %q", stdout.String(), typed)
			}

			entries, err := os.ReadDir(journal)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("journal files = %d, want the session's one", len(entries))
			}
			record, err := os.ReadFile(filepath.Join(journal, entries[0].Name()))
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Contains(record, []byte(typed)); got != test.recorded {
				t.Errorf("stdin in the record = %v, want %v", got, test.recorded)
			}
		})
	}
}
