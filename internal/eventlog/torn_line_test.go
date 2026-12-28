// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/torn_line_test.go
package eventlog

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const tornLogEnv = "SUDOSRV_TEST_TORN_LOG"

// TestHelperWritePartly is not a test. In a child process of its own, because
// the file size limit applies to a whole process, it writes one event, then one
// that only partly fits, and then two more with the limit lifted.
func TestHelperWritePartly(t *testing.T) {
	spec := os.Getenv(tornLogEnv)
	if spec == "" {
		t.Skip("only runs as the child of another test")
	}
	format, path, _ := strings.Cut(spec, ":")
	l := &Logger{}
	s := logfileSettings(path)
	s.Format = format
	if err := l.Configure(s); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	logCommand(l, "/bin/first")

	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatalf("Getrlimit: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	small := limit
	small.Cur = uint64(info.Size()) + 30
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &small); err != nil {
		t.Fatalf("Setrlimit: %v", err)
	}
	logCommand(l, "/bin/second")
	// The daemon may be restarted, or reload, before the next event.
	if os.Getenv(tornLogEnv+"_REOPEN") != "" {
		if err := l.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := l.Configure(s); err != nil {
			t.Fatalf("Configure: %v", err)
		}
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatalf("Setrlimit: %v", err)
	}
	logCommand(l, "/bin/third")
	logCommand(l, "/bin/fourth")
}

// A record that could only be written in part, as on a full disk, does not
// take the next one with it: that starts on a line of its own.
func TestPartlyWrittenRecordDoesNotSwallowTheNext(t *testing.T) {
	for _, format := range []string{FormatSudo, FormatJSON} {
		for name, reopen := range map[string]string{"same file": "", "reopened": "1"} {
			t.Run(format+"/"+name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "events.log")
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperWritePartly$", "-test.v")
				cmd.Env = append(os.Environ(), tornLogEnv+"="+format+":"+path, tornLogEnv+"_REOPEN="+reopen)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("child: %v\n%s", err, out)
				}
				// The daemon's own log says what happened to the record.
				if !strings.Contains(string(out), "only partly written") || !strings.Contains(string(out), "/bin/second") {
					t.Errorf("the partial record was not reported with its content:\n%s", out)
				}

				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
				if len(lines) != 4 {
					t.Fatalf("got %d lines, want the first record, the partial one and two more:\n%s", len(lines), data)
				}
				if strings.Contains(lines[1], "/bin/third") {
					t.Errorf("the next record was appended to the partial one: %q", lines[1])
				}
				for i, command := range map[int]string{0: "/bin/first", 2: "/bin/third", 3: "/bin/fourth"} {
					if !strings.Contains(lines[i], command) {
						t.Errorf("line %d = %q, want the record of %s", i+1, lines[i], command)
					}
					// The record follows the "time : user : " that opens every line.
					if _, object, _ := strings.Cut(lines[i], " : alice : "); format == FormatJSON && !json.Valid([]byte(object)) {
						t.Errorf("line %d does not end in a JSON object: %q", i+1, lines[i])
					}
				}
			})
		}
	}
}
