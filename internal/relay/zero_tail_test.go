// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/zero_tail_test.go
package relay

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"time"
)

// untypedFrame is a record that parses, but as a ClientMessage of no type: it
// holds only a field this server does not know.
var untypedFrame = []byte{0, 0, 0, 3, 0xf8, 0x06, 0x01}

var zeroRuns = []int{1, 2, 3, 4, 5, 7, 8, 9, 64, 511, 4095, 4096}

// recordingUpstream acknowledges like a log server and hands over the messages
// of a connection once it ends.
func recordingUpstream(t *testing.T) (addr string, received func() []*pb.ClientMessage) {
	t.Helper()
	sessions := make(chan []*pb.ClientMessage, 1)
	addr = startAckServer(t, func(proc protocol.Processor) {
		var msgs []*pb.ClientMessage
		var elapsed time.Duration
		defer func() { sessions <- msgs }()
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			msgs = append(msgs, msg)
			if err := ackIO(proc, msg, &elapsed); err != nil {
				return
			}
			switch {
			case msg.GetAcceptMsg() != nil && msg.GetAcceptMsg().GetExpectIobufs():
				err = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			case msg.GetExitMsg() != nil:
				err = proc.WriteServerMessage(commitPointMsg(elapsed))
			}
			if err != nil {
				return
			}
		}
	})
	return addr, func() []*pb.ClientMessage {
		t.Helper()
		select {
		case msgs := <-sessions:
			return msgs
		case <-time.After(10 * time.Second):
			t.Fatal("the upstream saw no connection end")
			return nil
		}
	}
}

// deliverOrphan runs orphan recovery on j and returns what reached the upstream,
// which must include nothing empty.
func deliverOrphan(t *testing.T, j parkedJournal) []*pb.ClientMessage {
	t.Helper()
	addr, received := recordingUpstream(t)
	if err := FlushOrphanedFile(t.Context(), j.path, retryingConfig(j.dir, addr)); err != nil {
		t.Fatalf("FlushOrphanedFile: %v", err)
	}
	msgs := received()
	for i, msg := range msgs {
		if msg.GetType() == nil {
			t.Errorf("message %d sent upstream has no type", i)
		}
	}
	return msgs
}

func requireParkedIncomplete(t *testing.T, j parkedJournal, data []byte) {
	t.Helper()
	requireGone(t, j.path, j.path+FlushingSuffix)
	if !bytes.Equal(data, readBytes(t, j.path+IncompleteSuffix)) {
		t.Errorf("the parked journal is not the journal as it was")
	}
}

func requireRestartRefusedUntouched(t *testing.T, j parkedJournal, data []byte) {
	t.Helper()
	s, err := restart(t, j.dir, j.id)
	if err == nil {
		_ = s.Close()
		s.Wait()
		t.Fatal("restart was accepted")
	}
	if !bytes.Equal(data, readBytes(t, j.path)) {
		t.Errorf("the refused restart changed the journal")
	}
	requireUnowned(t, j.path)
}

func TestEveryLengthOfZeroTailEndsTheRecords(t *testing.T) {
	records := frameBytes(t, ioAccept(), secTtyout("kept"))
	lengths := []int{100_000} // more than one read buffer
	for n := 1; n <= 4096; n++ {
		lengths = append(lengths, n)
	}
	for _, n := range lengths {
		data := append(bytes.Clone(records), make([]byte, n)...)
		end, err := checkResumable(bytes.NewReader(data), oneSecond())
		if err != nil || end != int64(len(records)) {
			t.Fatalf("%d zeros: end = %d, %v, want %d", n, end, err, len(records))
		}
	}
}

func TestRestartDropsZeroTailAndDeliversSession(t *testing.T) {
	for _, n := range zeroRuns {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			j, _ := tornJournal(t, make([]byte, n), ioAccept(), secTtyout("before"))
			s, err := restart(t, j.dir, j.id)
			if err != nil {
				t.Fatalf("restart: %v", err)
			}
			for _, msg := range []*pb.ClientMessage{secTtyout("after"), exitMsg()} {
				if _, err := s.HandleClientMessage(msg); err != nil {
					t.Fatalf("%T: %v", msg.Type, err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			s.cancel()
			s.Wait()

			want := frameBytes(t, ioAccept(), secTtyout("before"), secTtyout("after"), exitMsg())
			if got := readBytes(t, j.path); !bytes.Equal(got, want) {
				t.Fatalf("resumed journal is %d bytes, want %d", len(got), len(want))
			}
			if got := deliverOrphan(t, j); len(got) != 4 {
				t.Errorf("upstream received %d messages, want 4", len(got))
			}
			requireGone(t, j.path, j.path+IncompleteSuffix)
		})
	}
}

func TestDeliveryOfZeroTailJournalParksIt(t *testing.T) {
	sessions := map[string][]*pb.ClientMessage{
		"I/O session without exit": {ioAccept(), secTtyout("a")},
		"complete I/O session":     {ioAccept(), secTtyout("a"), exitMsg()},
		"event-only session":       {eventOnlyAccept()},
		"complete event-only":      {eventOnlyAccept(), exitMsg()},
	}
	for name, msgs := range sessions {
		for _, n := range zeroRuns {
			t.Run(name+"/"+strconv.Itoa(n), func(t *testing.T) {
				j, data := tornJournal(t, make([]byte, n), msgs...)
				if got := deliverOrphan(t, j); len(got) != len(msgs) {
					t.Errorf("upstream received %d messages, want %d", len(got), len(msgs))
				}
				requireParkedIncomplete(t, j, data)
			})
		}
	}
}

func TestJournalOfZerosOnly(t *testing.T) {
	for _, n := range zeroRuns {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			j, data := tornJournal(t, make([]byte, n))
			requireRestartRefusedUntouched(t, j, data)
			if got := deliverOrphan(t, j); len(got) != 0 {
				t.Errorf("upstream received %d messages from a journal of zeros", len(got))
			}
			requireParkedIncomplete(t, j, data)
		})
	}
}

// What refuses a restart anyway still does, and nothing is cut off.
func TestZeroTailDoesNotMakeAJournalResumable(t *testing.T) {
	for name, msgs := range map[string][]*pb.ClientMessage{
		"complete":   {ioAccept(), secTtyout("a"), exitMsg()},
		"event-only": {eventOnlyAccept()},
	} {
		t.Run(name, func(t *testing.T) {
			j, data := tornJournal(t, make([]byte, 64), msgs...)
			requireRestartRefusedUntouched(t, j, data)
		})
	}
}

// Damage with data behind it is not a tail: truncating there would destroy
// records, so nothing does.
func TestDamageBeforeTheEndIsNeverCutOff(t *testing.T) {
	behind := frameBytes(t, secTtyout("behind the damage"))
	damage := map[string][]byte{
		"one empty record":      make([]byte, 4),
		"zeros":                 make([]byte, 4096),
		"zeros past one buffer": make([]byte, 100_000),
		"untyped record":        untypedFrame,
	}
	for name, run := range damage {
		t.Run(name, func(t *testing.T) {
			j, data := tornJournal(t, slices.Concat(run, behind), ioAccept(), secTtyout("a"))
			requireRestartRefusedUntouched(t, j, data)
			if got := deliverOrphan(t, j); len(got) != 2 {
				t.Errorf("upstream received %d messages, want the 2 before the damage", len(got))
			}
			requireParkedIncomplete(t, j, data)
		})
	}
}

func TestUntypedLastRecordIsDamage(t *testing.T) {
	j, data := tornJournal(t, untypedFrame, ioAccept(), secTtyout("a"))
	if got := deliverOrphan(t, j); len(got) != 2 {
		t.Errorf("upstream received %d messages, want 2", len(got))
	}
	requireParkedIncomplete(t, j, data)

	j, data = tornJournal(t, untypedFrame, ioAccept(), secTtyout("a"))
	s, err := restart(t, j.dir, j.id)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer func() { _ = s.Close(); s.Wait() }()
	if got := readBytes(t, j.path); !bytes.Equal(got, data[:len(data)-len(untypedFrame)]) {
		t.Errorf("the untyped record was not cut off")
	}
}

// A client can put an empty frame on the wire. It is refused, and the session
// and its journal go on as before.
func TestMessageWithoutATypeIsNotJournalled(t *testing.T) {
	unknown := &pb.ClientMessage{}
	unknown.ProtoReflect().SetUnknown(untypedFrame[4:])
	for name, msg := range map[string]*pb.ClientMessage{"empty": {}, "unknown field only": unknown} {
		t.Run(name, func(t *testing.T) {
			s := newJournalSession(t)
			before := readBytes(t, s.cacheFileName)
			if resp, err := s.HandleClientMessage(msg); resp != nil || !errors.Is(err, errNoMessage) {
				t.Fatalf("resp=%v err=%v, want errNoMessage", resp, err)
			}
			if !bytes.Equal(before, readBytes(t, s.cacheFileName)) {
				t.Errorf("the journal changed")
			}
			requireGone(t, s.cacheFileName+FailedSuffix)
			if resp, err := s.HandleClientMessage(exitMsg()); err != nil || resp.GetCommitPoint() == nil {
				t.Errorf("exit after the refusal: resp=%v err=%v", resp, err)
			}
		})
	}
}
