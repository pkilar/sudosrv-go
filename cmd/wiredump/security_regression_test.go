// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sudosrv/internal/protocol"
)

// Pins that the length prefix is bounded BEFORE the allocation. Checking only
// afterwards would let a four-byte file make the tool reserve 4 GiB.
func TestDumpRefusesOversizedFrameWithoutAllocating(t *testing.T) {
	prefix := binary.BigEndian.AppendUint32(nil, protocol.MaxMessageSize+1)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := dump(bytes.NewReader(prefix), &bytes.Buffer{}, true)
	runtime.ReadMemStats(&after)

	if res.err == nil || !strings.Contains(res.err.Error(), "exceeds limit") {
		t.Fatalf("frame one byte over the cap: err = %v, want the size limit", res.err)
	}
	// A buffer for the claimed frame would be over 2 MiB.
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Errorf("refusing the frame allocated %d bytes", got)
	}
}

// Pins the exit status for a cut-off file. A script that trusts status 0 would
// otherwise take a truncated journal for the whole session.
func TestRunReportsATruncatedFileInItsExitStatus(t *testing.T) {
	first := journal(t, ttyout(0, "prompt")).Len()
	whole := journal(t, ttyout(0, "prompt"), ttyout(0, "output")).Bytes()

	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	stdout := os.Stdout
	os.Stdout = devNull
	t.Cleanup(func() {
		os.Stdout = stdout
		_ = devNull.Close()
	})

	for _, tt := range []struct {
		name   string
		length int
		status int
	}{
		{"Intact", len(whole), 0},
		{"CutInsideLengthPrefix", first + 2, 1},
		{"CutInsideBody", len(whole) - 4, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "session.journal")
			if err := os.WriteFile(path, whole[:tt.length], 0600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := run(path, false); got != tt.status {
				t.Errorf("run() = %d, want %d", got, tt.status)
			}
		})
	}
}
