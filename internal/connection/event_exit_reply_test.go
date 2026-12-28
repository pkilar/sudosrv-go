// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"testing"
)

// A session without an I/O log is never acknowledged: C finishes at the exit
// and closes (logsrvd/logsrvd.c, handle_exit), in either mode.
func TestAnExitWithoutAnIOLogGetsNoReply(t *testing.T) {
	for name, config := range commitModes() {
		t.Run(name, func(t *testing.T) {
			lh := startHandler(t, config(t), nil)
			lh.send(t, acceptAt(100, 0, "/bin/true", false))
			lh.send(t, exitWith(0))
			// The first thing the client reads is the end of the stream.
			lh.expectClosed(t)
			lh.expectReturned(t)
		})
	}
}
