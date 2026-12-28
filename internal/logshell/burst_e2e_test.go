// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/burst_e2e_test.go
package logshell

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// minBurstMessages is the point below which the comparison stops meaning
// anything: a throttle costs a session that short too little to tell apart from
// the noise of connect and handshake.
//
// How many messages a given volume of output turns into is NOT a property of
// this code: it depends on how the kernel coalesces the shell's writes before
// our read drains them, which varies with machine speed and load. The same
// command measured 3426 messages on a developer laptop and 418 on a CI runner,
// an eight-fold spread. That is why the burst below is sized so that even
// heavy coalescing clears this bar with room to spare, rather than the
// bar being tuned to whatever one machine happened to produce.
const minBurstMessages = 300

// maxBurstCostPerMessage is the most each message of a burst may add to a
// session. It separates a throttle from a busy machine: the old limit of 100
// messages per second cost every message 10ms, while delivery without one takes
// a fraction of a millisecond.
const maxBurstCostPerMessage = 5 * time.Millisecond

// burstAttempts is how often the burst may be measured. Load makes one
// measurement slow; a throttle makes all of them slow.
const burstAttempts = 3

// TestBurstOfOutputIsNotThrottled guards the defect that made recordings lie.
//
// `seq 1 200000` is ~1.3MB and is over in about a second, but it reaches the
// server as hundreds or thousands of separate ttyout buffers. Throttled to
// 100/sec that took far longer, and the cost was not merely slowness:
//
//   - logsh writes the user's terminal BEFORE recording, so the session still
//     looked instant to the person being recorded while delivery fell behind.
//     The backlog was then charged to whatever event came next and written into
//     the timing file as elapsed time, so a replay showed multi-second pauses
//     between a keystroke and its output that never happened. A transcript that
//     misstates when things happened is worse than one that arrives late.
//   - Logout blocked until the backlog drained, because the exit waits for the
//     server to commit the session.
//
// What the burst costs is compared with a session that has no output, measured
// in the same run, so that neither the machine's speed nor its load decides the
// result.
func TestBurstOfOutputIsNotThrottled(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the daemon")
	}
	addr, logDir := startSudosrv(t)

	cfg := DefaultConfig()
	cfg.Server.LogServers = []string{addr}
	cfg.LogTTYOut = true

	session := func(script string) time.Duration {
		t.Helper()
		_, slave := outerTerminal(t)
		var userSaw bytes.Buffer
		started := time.Now()
		if _, err := RunRecorded(t.Context(), RunSpec{
			Config:     cfg,
			Invocation: Invocation{Name: "lbash", LoginShell: true, Args: []string{"-c", script}},
			ShellPath:  "/bin/sh",
			EnvShell:   "/bin/sh",
		}, TerminalIO{In: slave, Out: &userSaw}); err != nil {
			t.Fatalf("RunRecorded(%q): %v", script, err)
		}
		return time.Since(started)
	}

	for attempt := 1; ; attempt++ {
		baseline := session("true")
		earlier := timingEvents(t, logDir)
		elapsed := session("seq 1 200000")

		var messages int
		for path, n := range timingEvents(t, logDir) {
			if _, ok := earlier[path]; !ok {
				messages += n
			}
		}
		// If the burst ever stops arriving as many small buffers this test
		// would still pass, but it would no longer be testing throttling -- so
		// say so rather than reporting a silent success.
		if messages < minBurstMessages {
			t.Fatalf("the burst produced only %d messages, below the %d needed for the "+
				"comparison to mean anything; this no longer exercises per-message "+
				"throttling", messages, minBurstMessages)
		}

		cost, limit := elapsed-baseline, time.Duration(messages)*maxBurstCostPerMessage
		t.Logf("%d messages added %v to a session of %v, limit %v", messages,
			cost.Round(time.Millisecond), baseline.Round(time.Millisecond), limit)
		if cost < limit {
			return
		}
		if attempt == burstAttempts {
			t.Fatalf("%d messages added %v to the session, want under %v: a legitimate "+
				"terminal burst is being throttled, which distorts the recorded timing "+
				"and delays logout", messages, cost.Round(time.Millisecond), limit)
		}
	}
}

// timingEvents counts the events in each session's timing file under root.
func timingEvents(t *testing.T, root string) map[string]int {
	t.Helper()
	events := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == root {
			return nil
		}
		if err != nil || d.Name() != "timing" {
			return err
		}
		timing, err := os.ReadFile(path)
		events[path] = strings.Count(string(timing), "\n")
		return err
	})
	if err != nil {
		t.Fatalf("reading the timing files under %s: %v", root, err)
	}
	return events
}
