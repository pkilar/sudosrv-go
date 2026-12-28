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
// that the client has been told. It says what a commit_point may cover, while
// the session runs (see commit_cadence.go) and when the server shuts down.
type commitClock struct {
	// stored is the session time of everything the session has taken, counted
	// from the start of the command, and sent that of the last commit_point.
	stored, sent time.Duration
	// boundary is where the last record that took stored forward began: the
	// last record boundary strictly before stored, and so one that a restart
	// accepts as a resume_point.
	boundary time.Duration
	// announced is set once a commit_point has been sent on this connection.
	announced bool
	// due is the position taken at the last tick, to be sent at the next one
	// if isDue is set.
	due   time.Duration
	isDue bool
	// tick is when the next one falls due, zero while nothing waits for one.
	tick time.Time
}

// resume starts the clock of a resumed session at its resume point, which the
// client holds already.
func (c *commitClock) resume(point *pb.TimeSpec) {
	c.stored = protocol.DelayDuration(point)
	c.sent, c.boundary = c.stored, c.stored
}

// record counts a message the session has stored, and reports whether it is one
// of the records of an I/O log, which a commit_point covers.
func (c *commitClock) record(msg *pb.ClientMessage) bool {
	var delay *pb.TimeSpec
	switch m := msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf:
		delay = m.TtyinBuf.GetDelay()
	case *pb.ClientMessage_StdinBuf:
		delay = m.StdinBuf.GetDelay()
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
		return false
	}
	switch next := protocol.AddDelay(c.stored, protocol.DelayDuration(delay)); {
	case next > c.stored:
		c.boundary, c.stored = c.stored, next
	case c.isDue && c.due == c.stored:
		// The record adds no time, so the position taken would cover it, and it
		// has only just been stored. Fall back to the boundary before it.
		c.due, c.isDue = c.boundary, c.boundary < c.stored
	}
	return true
}

// acknowledged notes a commit_point the session has answered with, which it
// does only once everything it covers is stored.
func (c *commitClock) acknowledged(point *pb.TimeSpec) {
	c.sent, c.announced = protocol.DelayDuration(point), true
}

// pending returns the commit_point to send for a session that has since been
// closed without its ExitMessage, if it is ahead of the last one sent.
//
// It never covers the last stored record. A commit_point counts session time,
// which an ExitMessage adds nothing to, so one for everything stored is the one
// a client that has sent its exit is waiting for: sudo's plugin
// (plugins/sudoers/log_client.c, handle_commit_point in the CLOSING state) would
// take the session as finished, and the exit status would be lost.
// sudo_logsrvd's server_shutdown does acknowledge all that is stored.
func (c *commitClock) pending() (*pb.TimeSpec, bool) {
	if c.boundary <= c.sent {
		return nil, false
	}
	return timeSpec(c.boundary), true
}

func timeSpec(d time.Duration) *pb.TimeSpec {
	return &pb.TimeSpec{TvSec: int64(d / time.Second), TvNsec: int32(d % time.Second)}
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
// commit_point, short of the last record (see commitClock.pending). The session
// is closed first, so that nothing acknowledged is still buffered, and nothing
// is sent if that fails. It reports false if the client did not take the
// message, after which there is no use writing to it.
//
// unstored is a message that was read and will not be stored, or nil. If it is
// the ExitMessage, nothing more is acknowledged at all.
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
