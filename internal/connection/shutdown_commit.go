// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/shutdown_commit.go

package connection

import (
	"log/slog"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// commitClock follows how much of a session's time is stored and how much of
// that the client has been told, so that the rest can be acknowledged when the
// server shuts down.
type commitClock struct {
	// stored is the session time of everything the session has taken, counted
	// from the start of the command, and sent that of the last commit_point.
	stored, sent time.Duration
	// With fsync_on_commit, a stream file first written since the last
	// commit_point has a name that is not yet on disk. unnamed says there is
	// one, and named how much was stored before it.
	unnamed bool
	named   time.Duration
	// onDemand holds the streams that have a file only once there is data for
	// them and have had some on this connection.
	onDemand map[string]bool
}

// resume starts the clock of a resumed session at its resume point, which the
// client holds already.
func (c *commitClock) resume(point *pb.TimeSpec) {
	c.stored = protocol.DelayDuration(point)
	c.sent = c.stored
}

// record counts a message the session has stored. syncedNames says that a
// commit_point also covers the names of the files it is about.
func (c *commitClock) record(msg *pb.ClientMessage, syncedNames bool) {
	var delay *pb.TimeSpec
	var onDemand string
	switch m := msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf:
		delay, onDemand = m.TtyinBuf.GetDelay(), "ttyin"
	case *pb.ClientMessage_StdinBuf:
		delay, onDemand = m.StdinBuf.GetDelay(), "stdin"
	case *pb.ClientMessage_TtyoutBuf:
		delay = m.TtyoutBuf.GetDelay()
	case *pb.ClientMessage_StdoutBuf:
		delay = m.StdoutBuf.GetDelay()
	case *pb.ClientMessage_StderrBuf:
		delay = m.StderrBuf.GetDelay()
	case *pb.ClientMessage_WinsizeEvent:
		delay = m.WinsizeEvent.GetDelay()
	case *pb.ClientMessage_SuspendEvent:
		delay = m.SuspendEvent.GetDelay()
	default:
		return
	}
	if syncedNames && onDemand != "" && !c.onDemand[onDemand] {
		if c.onDemand == nil {
			c.onDemand = make(map[string]bool)
		}
		c.onDemand[onDemand] = true
		if !c.unnamed {
			c.unnamed, c.named = true, c.stored
		}
	}
	c.stored = protocol.AddDelay(c.stored, protocol.DelayDuration(delay))
}

// acknowledged notes a commit_point the session has answered with, which it
// does only once everything it covers is stored, names included.
func (c *commitClock) acknowledged(point *pb.TimeSpec) {
	c.sent = protocol.DelayDuration(point)
	c.unnamed = false
}

// pending returns the commit_point to send for a session that has since been
// closed, if it is ahead of the last one sent.
func (c *commitClock) pending() (*pb.TimeSpec, bool) {
	stored := c.stored
	if c.unnamed {
		stored = c.named
	}
	if stored <= c.sent {
		return nil, false
	}
	return &pb.TimeSpec{
		TvSec:  int64(stored / time.Second),
		TvNsec: int32(stored % time.Second),
	}, true
}

// closeSession closes the session, once, and returns what went wrong then.
func (h *Handler) closeSession() error {
	if !h.sessionClosed {
		h.sessionClosed = true
		h.sessionCloseErr = h.session.Close()
		if h.sessionCloseErr != nil {
			slog.Error("Failed to close session", "error", h.sessionCloseErr, "remote_addr", h.conn.RemoteAddr())
		}
	}
	return h.sessionCloseErr
}

// sendFinalCommitPoint acknowledges what an I/O session holds beyond its last
// commit_point, as sudo_logsrvd's server_shutdown does (logsrvd/logsrvd.c).
// The session is closed first, so that nothing acknowledged is still buffered,
// and nothing is sent if that fails. It reports false if the client did not
// take the message, after which there is no use writing to it.
//
// unstored is a message that was read and will not be stored, or nil. An
// ExitMessage takes no session time, so a commit_point covering all before it
// would tell the client that the whole exchange is stored: none is sent then.
func (h *Handler) sendFinalCommitPoint(unstored *pb.ClientMessage) bool {
	if h.session == nil || unstored.GetExitMsg() != nil {
		return true
	}
	point, ok := h.clock.pending()
	if !ok || h.closeSession() != nil {
		return true
	}
	msg := &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: point}}
	if err := h.writeServerMessage(msg); err != nil {
		slog.Debug("Failed to send the final commit point", "error", err, "remote_addr", h.conn.RemoteAddr())
		return false
	}
	return true
}
