// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The packaged unit must let the daemon finish its own shutdown: the wait for
// connections, then up to 5 seconds for the management API and up to 10 for
// the event log to take its last records. A shorter TimeoutStopSec has systemd
// kill the daemon while it is still writing them.
func TestUnitAllowsTheWholeShutdown(t *testing.T) {
	unit, err := os.ReadFile("../../packaging/systemd/sudosrv.service")
	if err != nil {
		t.Fatal(err)
	}
	var stop time.Duration
	for line := range strings.SplitSeq(string(unit), "\n") {
		if value, ok := strings.CutPrefix(line, "TimeoutStopSec="); ok {
			if stop, err = time.ParseDuration(strings.TrimSpace(value)); err != nil {
				t.Fatalf("TimeoutStopSec=%s: %v", value, err)
			}
		}
	}
	if need := shutdownTimeout + 15*time.Second; stop <= need {
		t.Errorf("TimeoutStopSec is %v, want more than the %v the daemon may take to stop", stop, need)
	}
}
