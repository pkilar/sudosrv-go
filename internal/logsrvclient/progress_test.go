// SPDX-License-Identifier: Apache-2.0
package logsrvclient

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

const stallTimeout = 400 * time.Millisecond

func commitAt(d time.Duration) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{
		TvSec: int64(d / time.Second), TvNsec: int32(d % time.Second),
	}}}
}

// awaitCommit runs ReadCommitAtLeast for target against a server that does what
// reply says.
func awaitCommit(t *testing.T, target time.Duration, reply func(proc protocol.Processor, stop <-chan struct{})) (time.Duration, error) {
	t.Helper()
	addr := serveOnce(t, func(proc protocol.Processor, stop <-chan struct{}) {
		hello(proc)
		reply(proc, stop)
	})
	cfg := Config{ClientID: "t", UpstreamHost: addr, ConnectTimeout: 2 * time.Second, ResponseTimeout: stallTimeout}
	proc, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = proc.Close() }()
	// A wait that only progress bounds must not hang the test when it is wrong.
	ctx, cancel := context.WithTimeoutCause(t.Context(), 20*stallTimeout, errors.New("the test gave up"))
	defer cancel()
	started := time.Now()
	err = ReadCommitAtLeast(ctx, proc, cfg, target)
	if ctx.Err() != nil {
		t.Fatalf("still waiting after %v", time.Since(started))
	}
	return time.Since(started), err
}

// repeat sends the replies in turn, over and over, four to a timeout.
func repeat(replies ...*pb.ServerMessage) func(protocol.Processor, <-chan struct{}) {
	return func(proc protocol.Processor, stop <-chan struct{}) {
		for i := 0; ; i++ {
			if proc.WriteServerMessage(replies[i%len(replies)]) != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(stallTimeout / 4):
			}
		}
	}
}

// Only a commit point later than every one before it is progress: a server that
// says anything else, however often, is given up on after the timeout.
func TestReadCommitAtLeastGivesUpOnAServerThatIsNotAdvancing(t *testing.T) {
	zero := &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{}}}
	for name, replies := range map[string][]*pb.ServerMessage{
		"the same commit point":          {commitAt(time.Second)},
		"a zero commit point":            {zero},
		"a commit point with none in it": {{Type: &pb.ServerMessage_CommitPoint{}}},
		"two taking turns":               {commitAt(2 * time.Second), commitAt(time.Second)},
		"a negative one":                 {commitAt(-time.Second)},
		"log IDs":                        {{Type: &pb.ServerMessage_LogId{LogId: "id"}}},
		"greetings":                      {{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}},
		"empty messages":                 {{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			waited, err := awaitCommit(t, time.Hour, repeat(replies...))
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("ReadCommitAtLeast = %v, want context.DeadlineExceeded", err)
			}
			if waited < stallTimeout {
				t.Errorf("gave up after %v, before the timeout of %v", waited, stallTimeout)
			}
		})
	}
}

// Silence after progress is still silence.
func TestReadCommitAtLeastGivesUpWhenProgressStops(t *testing.T) {
	_, err := awaitCommit(t, time.Hour, func(proc protocol.Processor, stop <-chan struct{}) {
		_ = proc.WriteServerMessage(commitAt(time.Second))
		_ = proc.WriteServerMessage(commitAt(2 * time.Second))
		<-stop
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ReadCommitAtLeast = %v, want context.DeadlineExceeded", err)
	}
}

// A slow server that is getting somewhere is waited for, far beyond the timeout.
func TestReadCommitAtLeastWaitsForASlowServerThatAdvances(t *testing.T) {
	const steps = 12
	waited, err := awaitCommit(t, steps*time.Nanosecond, func(proc protocol.Processor, stop <-chan struct{}) {
		for i := 1; i <= steps; i++ {
			select {
			case <-stop:
				return
			case <-time.After(stallTimeout / 4):
			}
			_ = proc.WriteServerMessage(commitAt(time.Duration(i)))
		}
		<-stop
	})
	if err != nil {
		t.Fatalf("ReadCommitAtLeast = %v after %v, want nil", err, waited)
	}
	if waited <= 2*stallTimeout {
		t.Errorf("waited only %v: the test shows nothing", waited)
	}
}

// A commit point past what a Duration holds covers everything: it does not wrap
// round to the past.
func TestReadCommitAtLeastTakesAHugeCommitPoint(t *testing.T) {
	_, err := awaitCommit(t, time.Hour, func(proc protocol.Processor, stop <-chan struct{}) {
		_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
			CommitPoint: &pb.TimeSpec{TvSec: math.MaxInt64},
		}})
		<-stop
	})
	if err != nil {
		t.Errorf("ReadCommitAtLeast = %v, want nil", err)
	}
}

func TestReadCommitAtLeastEndsWithItsContext(t *testing.T) {
	addr := serveOnce(t, func(proc protocol.Processor, stop <-chan struct{}) {
		hello(proc)
		<-stop
	})
	cfg := Config{ClientID: "t", UpstreamHost: addr, ConnectTimeout: 2 * time.Second, ResponseTimeout: time.Minute}
	proc, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = proc.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := ReadCommitAtLeast(ctx, proc, cfg, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadCommitAtLeast = %v, want context.Canceled", err)
	}
}
