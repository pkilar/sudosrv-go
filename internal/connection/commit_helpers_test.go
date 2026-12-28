// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/commit_helpers_test.go

package connection

import (
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// testTick is a commit interval short enough to wait for.
const testTick = 10 * time.Millisecond

// commitAfter sends msg, a record of an I/O log, and returns the reply, which is
// the commit_point that follows it. The timer is short for this record alone, so
// that nothing sent later is acknowledged while the test is not reading. The
// handler reads the interval only as it takes a record or a tick, and it has
// done with both once the reply is in.
func commitAfter(t *testing.T, lh *liveHandler, msg *pb.ClientMessage) *pb.ServerMessage {
	t.Helper()
	lh.handler.commitInterval = testTick
	lh.send(t, msg)
	reply := lh.reply(t)
	lh.handler.commitInterval = commitPointInterval
	return reply
}
