// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/server"
)

// The packaged unit must let the daemon finish its own shutdown: the management
// API's requests, the wait for connections, and the event log taking or
// reporting its last records, each of which is bounded. The margin is one more
// drain of the event log, for a reload that is under way when the stop arrives. A shorter TimeoutStopSec has
// systemd kill the daemon while it is still writing them.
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
	drain := eventlog.DrainTimeout + eventlog.DrainGrace + eventlog.DrainReportTimeout
	margin := drain
	if need := server.APIShutdownTimeout + shutdownTimeout + drain + margin; stop <= need {
		t.Errorf("TimeoutStopSec is %v, want more than the %v the daemon may take to stop", stop, need)
	}
}
