package storage

import (
	"math"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"
)

// The largest values a message may carry have to leave a session that
// sudoreplay reads to the end.
func TestSessionAtTheLimitsOfDelaysAndSizesReplays(t *testing.T) {
	most := &pb.TimeSpec{TvSec: math.MaxInt64, TvNsec: 999999999}
	winsize := func(delay *pb.TimeSpec, rows, cols int32) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: delay, Rows: rows, Cols: cols}}}
	}

	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("BEFORE\n"))
	send(t, s, winsize(most, 65535, 65535))
	send(t, s, winsize(&pb.TimeSpec{}, 0, 0))
	for _, signal := range []string{"STOP", "TSTP", "CONT", "TTIN", "TTOU"} {
		send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: most, Signal: signal}}})
	}
	send(t, s, outputMsg("AFTER\n"))
	if got := s.cumulativeDelay; got != math.MaxInt64 {
		t.Errorf("elapsed = %d, want it held at the largest value", got)
	}

	assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "AFTER")
}
