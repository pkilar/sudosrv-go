// SPDX-License-Identifier: Apache-2.0

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// openDescriptors counts this process's descriptors on path.
func openDescriptors(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	n := 0
	for _, e := range entries {
		// One closed since it was listed cannot be read, and is not open.
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == path {
			n++
		}
	}
	return n
}

// A reload that fails at the listeners never opens the event logfile it names,
// however many times it is tried: none is created, and the one in force stays
// the only one open.
func TestRejectedReload_NeverOpensTheNewEventLog(t *testing.T) {
	srv, addr, eventPath := startEventLogServer(t, "")
	dir, err := filepath.EvalSymlinks(filepath.Dir(eventPath))
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	eventPath = filepath.Join(dir, filepath.Base(eventPath))
	prepared := filepath.Join(dir, "prepared.log")
	// An address in use fails the reload at the listeners.
	broken := strings.NewReplacer("events.log", "prepared.log", addr, occupiedAddress(t)).
		Replace(string(readFile(t, srv.configPath)))
	writeFile(t, srv.configPath, []byte(broken))
	logs := captureAllLogs(t)

	for range 3 {
		srv.reload()
	}

	if output := logs.String(); !strings.Contains(output, "listeners could not be rebuilt") {
		t.Fatalf("reload did not fail at the listeners:\n%s", output)
	}
	if n := openDescriptors(t, prepared); n != 0 {
		t.Errorf("descriptors open on the rejected logfile = %d, want 0", n)
	}
	// The count means something: the logfile in force is open exactly once.
	if n := openDescriptors(t, eventPath); n != 1 {
		t.Errorf("descriptors open on the logfile in force = %d, want 1", n)
	}
	logAccept("/bin/after-rejection")
	if _, err := os.Lstat(prepared); !os.IsNotExist(err) {
		t.Errorf("Lstat(%s) = %v, want it never created", prepared, err)
	}
}
