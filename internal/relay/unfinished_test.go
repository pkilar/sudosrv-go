// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// testCommitInterval is the commit interval of the scripted upstreams, and of
// the relay talking to them.
const testCommitInterval = 200 * time.Millisecond

// quickCommits gives the relay an upstream's short commit interval.
func quickCommits(ctx context.Context) context.Context {
	return context.WithValue(ctx, commitIntervalKey{}, testCommitInterval)
}

// ackIO answers an I/O record with a commit point that covers it, as a log
// server does in time. elapsed is the session's clock so far.
func ackIO(proc protocol.Processor, msg *pb.ClientMessage, elapsed *time.Duration) error {
	*elapsed = protocol.AddDelay(*elapsed, protocol.DelayDuration(messageDelay(msg)))
	if stream, _ := extractIoDelay(msg); stream == "" {
		return nil
	}
	return proc.WriteServerMessage(commitPointMsg(*elapsed))
}

// taken is what a scripted upstream saw of one connection.
type taken struct {
	msgs      []*pb.ClientMessage
	committed time.Duration // the latest commit point it sent
}

// commitsAsItStores behaves as a server of this project does: a commit point as
// it stores an I/O record, if it is the first or the interval has passed since
// the previous one, and none otherwise. perRecord is how long storing takes.
func commitsAsItStores(perRecord time.Duration, seen chan<- taken) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		var (
			got     taken
			elapsed time.Duration
			last    time.Time
		)
		defer func() { seen <- got }()
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			got.msgs = append(got.msgs, msg)
			if msg.GetAcceptMsg().GetExpectIobufs() {
				if proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}) != nil {
					return
				}
				continue
			}
			elapsed = protocol.AddDelay(elapsed, protocol.DelayDuration(messageDelay(msg)))
			if stream, _ := extractIoDelay(msg); stream == "" {
				continue
			}
			time.Sleep(perRecord) // the storage being simulated
			if time.Since(last) >= testCommitInterval {
				last, got.committed = time.Now(), elapsed
				if proc.WriteServerMessage(commitPointMsg(elapsed)) != nil {
					return
				}
			}
		}
	}
}

func winsize(seconds int64) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{
		Delay: &pb.TimeSpec{TvSec: seconds}, Rows: 24, Cols: 80,
	}}}
}

func suspend(seconds int64) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{
		Delay: &pb.TimeSpec{TvSec: seconds}, Signal: "TSTP",
	}}}
}

func untimed(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{}, Data: []byte(data),
	}}}
}

// Whatever follows the last I/O record, and however long the upstream takes to
// store what precedes it, the journal is set aside only once a commit point has
// covered that record and the upstream has read everything.
func TestUnfinishedSessionWaitsForACommitPointThatCoversIt(t *testing.T) {
	many := []*pb.ClientMessage{ioAccept()}
	for range 12 {
		many = append(many, secTtyout("x"))
	}
	for name, c := range map[string]struct {
		msgs      []*pb.ClientMessage
		perRecord time.Duration
		covers    time.Duration // the elapsed time at the last I/O record
	}{
		"one I/O record":                {msgs: []*pb.ClientMessage{ioAccept(), secTtyout("a")}, covers: time.Second},
		"several":                       {msgs: []*pb.ClientMessage{ioAccept(), secTtyout("a"), secTtyout("b"), secTtyout("c")}, covers: 3 * time.Second},
		"storage slower than the wait":  {msgs: many, perRecord: testCommitInterval / 5, covers: 12 * time.Second},
		"window and suspend after it":   {msgs: []*pb.ClientMessage{ioAccept(), secTtyout("a"), secTtyout("b"), winsize(5), suspend(7)}, covers: 2 * time.Second},
		"records that add no time":      {msgs: []*pb.ClientMessage{ioAccept(), secTtyout("a"), untimed("b"), untimed("c")}, covers: time.Second},
		"no time at all":                {msgs: []*pb.ClientMessage{ioAccept(), untimed("a"), untimed("b")}},
		"no I/O records":                {msgs: []*pb.ClientMessage{ioAccept(), winsize(3)}},
		"nothing but the accept":        {msgs: []*pb.ClientMessage{ioAccept()}},
		"a sub-command among the input": {msgs: []*pb.ClientMessage{ioAccept(), secTtyout("a"), eventOnlyAccept(), secTtyout("b")}, covers: 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seen := make(chan taken, 1)
			cfg := durabilityConfig(startExchangeUpstream(t, nil, commitsAsItStores(c.perRecord, seen)))
			j := newParkedJournal(t, c.msgs...)
			content := readBytes(t, j.path)
			cfg.RelayCacheDirectory = j.dir

			if err := FlushOrphanedFile(quickCommits(t.Context()), j.path, cfg); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireParkedAs(t, j.path, IncompleteSuffix, content)
			got := <-seen
			if !slices.EqualFunc(got.msgs, c.msgs, func(a, b *pb.ClientMessage) bool { return proto.Equal(a, b) }) {
				t.Errorf("upstream was sent %v, want %v", got.msgs, c.msgs)
			}
			if got.committed < c.covers {
				t.Errorf("latest commit point = %v, want at least %v", got.committed, c.covers)
			}
		})
	}
}

// storeUntil reads I/O records, acknowledging none, until it has read n of
// them, then does what then says.
func storeUntil(n int, then exchange) exchange {
	return func(proc protocol.Processor, conn net.Conn) {
		for stored := 0; stored < n; {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			if msg.GetAcceptMsg() != nil {
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			}
			if stream, _ := extractIoDelay(msg); stream != "" {
				stored++
			}
		}
		then(proc, conn)
	}
}

// Anything short of a covering commit point followed by a clean close leaves
// the journal for another attempt, which sends it all again.
func TestUnfinishedSessionIsKeptUntilTheUpstreamConfirmsIt(t *testing.T) {
	journal := []*pb.ClientMessage{ioAccept(), secTtyout("one"), secTtyout("two"), secTtyout("three"), secTtyout("four")}
	commit := func(proc protocol.Processor, seconds int) {
		_ = proc.WriteServerMessage(commitPointMsg(time.Duration(seconds) * time.Second))
	}
	for name, misbehave := range map[string]func(t *testing.T) exchange{
		"never commits and never closes": func(*testing.T) exchange {
			return func(proc protocol.Processor, conn net.Conn) { storeUntil(4, takeAndClose)(proc, conn) }
		},
		"commits only the first record": func(*testing.T) exchange {
			return storeUntil(1, func(proc protocol.Processor, conn net.Conn) {
				commit(proc, 1)
				drain(proc)
			})
		},
		"closes without committing": func(*testing.T) exchange {
			return storeUntil(4, func(protocol.Processor, net.Conn) {})
		},
		"resets half way": func(t *testing.T) exchange { return storeUntil(2, resetNow(t)) },
		"resets while the last record is held": func(t *testing.T) exchange {
			return storeUntil(3, func(proc protocol.Processor, conn net.Conn) {
				commit(proc, 3)
				resetNow(t)(proc, conn)
			})
		},
		"commits everything, then resets": func(t *testing.T) exchange {
			return storeUntil(4, func(proc protocol.Processor, conn net.Conn) {
				commit(proc, 4)
				resetNow(t)(proc, conn)
			})
		},
		"commits everything, then never closes": func(*testing.T) exchange {
			return storeUntil(4, func(proc protocol.Processor, conn net.Conn) {
				commit(proc, 4)
				drain(proc)
				_, _ = conn.Read(make([]byte, 1)) // until the relay gives up
				for proc.WriteServerMessage(commitPointMsg(4*time.Second)) == nil {
					time.Sleep(testCommitInterval / 4)
				}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seen := make(chan taken, 1)
			addr := startExchangeUpstream(t, nil, misbehave(t), commitsAsItStores(0, seen))
			cfg := durabilityConfig(addr)
			cfg.ResponseTimeout = time.Second
			j := newParkedJournal(t, journal...)
			content := readBytes(t, j.path)
			cfg.RelayCacheDirectory = j.dir

			err := FlushOrphanedFile(quickCommits(t.Context()), j.path, cfg)
			if err == nil {
				t.Fatal("flush succeeded against an upstream that confirmed nothing")
			}
			if errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want a failure to retry", err)
			}
			requireKeptForRetry(t, j, content)

			if err := FlushOrphanedFile(quickCommits(t.Context()), j.path, cfg); err != nil {
				t.Fatalf("second attempt, against a good upstream: %v", err)
			}
			requireParkedAs(t, j.path, IncompleteSuffix, content)
			if got := <-seen; len(got.msgs) != len(journal) {
				t.Errorf("second attempt sent %d records, want all %d", len(got.msgs), len(journal))
			}
		})
	}
}

func resetNow(t *testing.T) exchange {
	return func(_ protocol.Processor, conn net.Conn) {
		tcp := tcpUnder(t, conn)
		_ = tcp.SetLinger(0)
		_ = tcp.Close()
	}
}

// A refusal parks the journal as one, at whichever wait it arrives.
func TestUnfinishedSessionRefusedByTheUpstreamIsParkedRejected(t *testing.T) {
	for name, after := range map[string]int{"while the last record is held": 1, "after the last record": 2} {
		for kind, reply := range map[string]*pb.ServerMessage{
			"error": errorReply("disk full"),
			"abort": {Type: &pb.ServerMessage_Abort{Abort: "no more"}},
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()
				addr := startExchangeUpstream(t, nil, storeUntil(after, func(proc protocol.Processor, _ net.Conn) {
					_ = proc.WriteServerMessage(reply)
					drain(proc)
				}))
				j := newParkedJournal(t, ioAccept(), secTtyout("one"), secTtyout("two"))
				content := readBytes(t, j.path)
				cfg := durabilityConfig(addr)
				cfg.RelayCacheDirectory = j.dir

				err := FlushOrphanedFile(quickCommits(t.Context()), j.path, cfg)
				if !errors.Is(err, ErrUpstreamRejected) {
					t.Fatalf("flush = %v, want ErrUpstreamRejected", err)
				}
				requireParkedAs(t, j.path, RejectedSuffix, content)
			})
		}
	}
}

// A shutdown during any of the waits ends the delivery at once and leaves the
// journal where the next start finds it.
func TestShutdownDuringAnUnfinishedDeliveryKeepsTheJournal(t *testing.T) {
	for name, c := range map[string]struct {
		stored  int           // the records the upstream reads before the cancel
		commits time.Duration // what it commits first, if anything
	}{
		"holding the last record": {stored: 2},
		"waiting for the commit":  {stored: 3},
		"waiting for it to close": {stored: 3, commits: 3 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			reached := make(chan struct{})
			addr := startExchangeUpstream(t, nil, storeUntil(c.stored, func(proc protocol.Processor, conn net.Conn) {
				if c.commits > 0 {
					_ = proc.WriteServerMessage(commitPointMsg(c.commits))
					drain(proc) // to the relay's end of stream
				}
				close(reached)
				_, _ = proc.ReadClientMessage()
				// Hold the connection until the relay lets go of it.
				for proc.WriteServerMessage(&pb.ServerMessage{}) == nil {
					time.Sleep(10 * time.Millisecond)
				}
			}))
			j := newParkedJournal(t, ioAccept(), secTtyout("one"), secTtyout("two"), secTtyout("three"))
			content := readBytes(t, j.path)
			cfg := durabilityConfig(addr)
			cfg.RelayCacheDirectory = j.dir
			cfg.ResponseTimeout = time.Minute
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), commitIntervalKey{}, time.Minute))
			if c.stored == 3 {
				// A short hold, so that the last record goes out.
				ctx, cancel = context.WithCancel(quickCommits(t.Context()))
			}
			defer cancel()

			done := make(chan error, 1)
			go func() { done <- RecoverOrphans(ctx, cfg) }()
			select {
			case <-reached:
			case <-time.After(10 * time.Second):
				t.Fatal("the upstream saw too little of the session")
			}
			cancel()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "failed to flush") {
					t.Errorf("RecoverOrphans = %v, want the failed flush", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("delivery still waiting after its context was cancelled")
			}
			WaitDeliveries()
			requireKeptForRetry(t, j, content)
		})
	}
}

// The default is what both sudo_logsrvd and this project's server use.
func TestUnfinishedSessionCommitIntervalDefault(t *testing.T) {
	if got := commitInterval(t.Context()); got != 10*time.Second {
		t.Errorf("commit interval = %v, want 10s", got)
	}
}
