// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/commit_cadence.go

package connection

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"sudosrv/internal/metrics"
	"sudosrv/internal/relay"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"
)

// A commit_point counts session time, which an ExitMessage adds nothing to, so
// one that covers the last record is the one a client that has sent its exit is
// waiting for: sudo's plugin keeps no copy and reads no error after it. A
// commit_point sent while the session runs therefore covers only what was stored
// a full interval ago or longer. It is sudo_logsrvd's cadence, a timer that
// starts with the I/O, with one interval of lag: each tick sends the position
// taken at the previous one and takes the next. A record is acknowledged one to
// two intervals after it was stored, and only if no exit was read in between.
// An exit that arrives more than an interval behind its last record can still be
// overtaken, as it can with sudo_logsrvd.

// commitPointInterval is sudo_logsrvd's ACK_FREQUENCY.
const commitPointInterval = 10 * time.Second

type commitIntervalKey struct{}

// WithCommitInterval returns a context whose handlers run their commit timer at
// interval instead of ACK_FREQUENCY. It is for the tests of packages that serve
// connections, which cannot wait that long.
func WithCommitInterval(ctx context.Context, interval time.Duration) context.Context {
	return context.WithValue(ctx, commitIntervalKey{}, interval)
}

func commitInterval(ctx context.Context) time.Duration {
	if interval, ok := ctx.Value(commitIntervalKey{}).(time.Duration); ok {
		return interval
	}
	return commitPointInterval
}

// committer is a session with an I/O log to acknowledge. Commit makes what it
// has stored as durable as a commit_point requires.
type committer interface{ Commit() error }

var (
	_ committer = (*storage.Session)(nil)
	_ committer = (*relay.Session)(nil)
)

// errExchangeOver reports that the connection is finished with, and that what
// there was to say about it has been said.
var errExchangeOver = errors.New("exchange over")

// schedule starts the timer, unless it is running.
func (c *commitClock) schedule(interval time.Duration) {
	if c.tick.IsZero() {
		c.tick = time.Now().Add(interval)
	}
}

// advance is a tick: it returns the position taken at the previous one, if that
// is to be sent, takes the next and sets the time of its tick. The timer stops
// once everything stored has been sent.
func (c *commitClock) advance(interval time.Duration) (point time.Duration, send bool) {
	point = c.due
	// The first commit_point is sent even for no time at all, as C does, for a
	// client whose records add none.
	send = c.isDue && (point > c.sent || point == c.sent && !c.announced)
	sent, announced := c.sent, c.announced
	if send {
		sent, announced = point, true
	}
	c.due, c.isDue = c.stored, c.stored > sent || !announced
	c.tick = time.Time{}
	if c.isDue {
		c.tick = time.Now().Add(interval)
	}
	return point, send
}

// readClientMessage reads the next message, sending the commit points that fall
// due before one begins to arrive. idleDeadline is the read deadline set for the
// message, zero for none.
func (h *Handler) readClientMessage(idleDeadline time.Time) (*pb.ClientMessage, error) {
	for !h.finished && !h.clock.tick.IsZero() {
		if !time.Now().Before(h.clock.tick) {
			if !h.commitTick() {
				return nil, errExchangeOver
			}
			continue
		}
		deadline := h.clock.tick
		if !idleDeadline.IsZero() && idleDeadline.Before(deadline) {
			deadline = idleDeadline
		}
		if err := h.setReadDeadline(deadline); err != nil {
			return nil, err
		}
		waitErr := h.processor.AwaitMessage()
		if err := h.setReadDeadline(idleDeadline); err != nil {
			return nil, err
		}
		if waitErr == nil {
			break
		}
		// Only the timer's own deadline, once it has passed, is a tick. Any
		// other one, the idle one among them, ends the connection.
		now := time.Now()
		idle := !idleDeadline.IsZero() && !now.Before(idleDeadline)
		if idle || now.Before(deadline) || !errors.Is(waitErr, os.ErrDeadlineExceeded) {
			return nil, waitErr
		}
	}
	return h.processor.ReadClientMessage()
}

// setReadDeadline sets the deadline of the reads that follow. It fails once the
// server is shutting down, whose own deadline it may have replaced.
func (h *Handler) setReadDeadline(deadline time.Time) error {
	if err := h.conn.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("set read deadline: %w", err)
	}
	return h.ctx.Err()
}

// commitTick sends the commit_point that has fallen due, if any. It reports
// false if the connection is finished with.
func (h *Handler) commitTick() bool {
	point, send := h.clock.advance(h.commitInterval)
	if !send {
		return true
	}
	if session, ok := h.session.(committer); ok {
		if err := session.Commit(); err != nil {
			metrics.Global.IncrementMessageErrors()
			slog.Error("Failed to store the session for a commit point", "error", err, "remote_addr", h.conn.RemoteAddr(),
				"message_errors", metrics.Global.GetMessageErrors())
			errMsg := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "Internal Server Error"}}
			h.answered = h.writeServerMessage(errMsg) == nil
			return false
		}
	}
	msg := &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: timeSpec(point)}}
	if err := h.writeServerMessage(msg); err != nil {
		if h.ctx.Err() != nil && errors.Is(err, os.ErrDeadlineExceeded) {
			slog.Info("Client did not take the commit point before the shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
		} else {
			slog.Error("Failed to write server message", "error", err, "remote_addr", h.conn.RemoteAddr())
		}
		return false
	}
	h.clock.acknowledged(msg.GetCommitPoint())
	return true
}
