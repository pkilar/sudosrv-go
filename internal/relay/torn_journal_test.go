// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"time"
)

func frameBytes(t *testing.T, msgs ...*pb.ClientMessage) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, msg := range msgs {
		if err := writeProtoMessage(&b, msg); err != nil {
			t.Fatalf("frame: %v", err)
		}
	}
	return b.Bytes()
}

// tornTails are the ways a crash can cut the record that follows the whole ones.
func tornTails(t *testing.T) map[string][]byte {
	record := frameBytes(t, secTtyout("torn away by a crash"))
	return map[string][]byte{
		"one byte of the prefix":   record[:1],
		"most of the prefix":       record[:3],
		"the prefix alone":         record[:4],
		"one byte of the payload":  record[:5],
		"all but one payload byte": record[:len(record)-1],
		"a longer record":          append(binary.BigEndian.AppendUint32(nil, 100), "short"...),
	}
}

// tornJournal is a parked journal holding msgs followed by tail.
func tornJournal(t *testing.T, tail []byte, msgs ...*pb.ClientMessage) (parkedJournal, []byte) {
	t.Helper()
	j := newParkedJournal(t, msgs...)
	data := append(frameBytes(t, msgs...), tail...)
	if err := os.WriteFile(j.path, data, 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	return j, data
}

func oneSecond() *pb.TimeSpec { return &pb.TimeSpec{TvSec: 1} }

// committingUpstream acknowledges an I/O session the way sudo_logsrvd does, and
// returns the records it received once it has committed.
func committingUpstream(t *testing.T) (addr string, received func() []byte) {
	t.Helper()
	sessions := make(chan []byte, 1)
	addr = startAckServer(t, func(proc protocol.Processor) {
		var records bytes.Buffer
		var elapsed time.Duration
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			if err := writeProtoMessage(&records, msg); err != nil {
				return
			}
			elapsed += protocol.DelayDuration(messageDelay(msg))
			switch {
			case msg.GetAcceptMsg() != nil:
				err = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			case msg.GetExitMsg() != nil:
				sessions <- records.Bytes()
				err = proc.WriteServerMessage(commitPointMsg(elapsed))
			}
			if err != nil {
				return
			}
		}
	})
	return addr, func() []byte { return <-sessions }
}

// What a restart appends behind a torn record would be read as that record's
// payload. The torn bytes go first, and the whole session is then delivered.
func TestRestartDropsTornTailAndDeliversSession(t *testing.T) {
	whole := []*pb.ClientMessage{ioAccept(), secTtyout("before the crash")}
	for name, tail := range tornTails(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := tornJournal(t, tail, whole...)
			addr, received := committingUpstream(t)
			upstream := durabilityConfig(addr)
			upstream.RelayCacheDirectory = j.dir
			upstream.ReconnectAttempts = 0 // flushed by hand below

			s, err := NewRestartSession(t.Context(), restartAt(j.id, oneSecond()), upstream, nil)
			if err != nil {
				t.Fatalf("NewRestartSession: %v", err)
			}
			if got := readBytes(t, j.path); !bytes.Equal(got, frameBytes(t, whole...)) {
				t.Fatalf("journal after restart is %d bytes, want the whole records only", len(got))
			}
			resumed := []*pb.ClientMessage{secTtyout("after the restart"), exitMsg()}
			for _, msg := range resumed {
				if _, err := s.HandleClientMessage(msg); err != nil {
					t.Fatalf("handle: %v", err)
				}
			}
			finish(t, s)

			want := frameBytes(t, append(whole[:2:2], resumed...)...)
			if got := readBytes(t, j.path); !bytes.Equal(got, want) {
				t.Fatalf("journal = %d bytes, want the %d of one continuous session", len(got), len(want))
			}
			if err := FlushOrphanedFile(t.Context(), j.path, upstream); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+IncompleteSuffix, j.path+RejectedSuffix)
			if got := received(); !bytes.Equal(got, want) {
				t.Errorf("upstream received %d bytes of records, want the %d of the whole session", len(got), len(want))
			}
		})
	}
}

func TestRefusedRestartLeavesJournalUntouched(t *testing.T) {
	torn := append(binary.BigEndian.AppendUint32(nil, 100), "short"...)
	cases := map[string]struct {
		msgs   []*pb.ClientMessage
		tail   []byte
		resume *pb.TimeSpec
		want   string
	}{
		"resume point inside the torn record": {
			msgs: []*pb.ClientMessage{ioAccept(), secTtyout("kept")}, tail: torn,
			resume: &pb.TimeSpec{TvSec: 1, TvNsec: 1}, want: "beyond",
		},
		"event-only session": {
			msgs: []*pb.ClientMessage{eventOnlyAccept()}, resume: &pb.TimeSpec{}, want: "event-only",
		},
		"event-only session with a torn tail": {
			msgs: []*pb.ClientMessage{eventOnlyAccept()}, tail: torn, resume: &pb.TimeSpec{}, want: "event-only",
		},
		"torn accept": {
			tail: torn, resume: &pb.TimeSpec{}, want: "no whole record",
		},
		"empty journal": {
			resume: &pb.TimeSpec{}, want: "no whole record",
		},
		"no accept first": {
			msgs: []*pb.ClientMessage{secTtyout("stray")}, resume: &pb.TimeSpec{}, want: "does not begin",
		},
		"complete session with bytes behind it": {
			msgs: []*pb.ClientMessage{ioAccept(), exitMsg()}, tail: torn, resume: &pb.TimeSpec{}, want: "complete",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := tornJournal(t, c.tail, c.msgs...)
			requireRefused(t, j, c.resume, c.want)
			if got := readBytes(t, j.path); !bytes.Equal(got, data) {
				t.Errorf("journal = %d bytes, want %d unchanged", len(got), len(data))
			}
		})
	}
}

func TestTornTailIsNotAppendedBehindWhenItCannotBeDropped(t *testing.T) {
	j, data := tornJournal(t, []byte{0, 0}, ioAccept())
	readOnly, err := os.Open(j.path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = readOnly.Close() }()

	err = dropTornTail(readOnly, int64(len(data)-2), "log-id")
	if err == nil || !strings.Contains(err.Error(), "drop torn record") {
		t.Errorf("dropTornTail on an unwritable journal = %v, want an error", err)
	}
}

// A journal is unlinked only if it was read to its end.
func TestFlushParksTornJournalWithItsWholeRecords(t *testing.T) {
	sessions := map[string]struct {
		msgs []*pb.ClientMessage
		sent int
	}{
		"I/O session without exit":   {[]*pb.ClientMessage{ioAccept(), secTtyout("a")}, 2},
		"I/O session after its exit": {[]*pb.ClientMessage{ioAccept(), secTtyout("a"), exitMsg()}, 3},
		"event-only session":         {[]*pb.ClientMessage{eventOnlyAccept()}, 1},
		"event-only after its exit":  {[]*pb.ClientMessage{eventOnlyAccept(), exitMsg()}, 2},
		"torn first record":          {nil, 0},
	}
	for name, sess := range sessions {
		for tailName, tail := range tornTails(t) {
			t.Run(name+"/"+tailName, func(t *testing.T) {
				j, data := tornJournal(t, tail, sess.msgs...)
				upstream, err := newMockUpstreamServer(t, "127.0.0.1:0")
				if err != nil {
					t.Fatalf("mock upstream: %v", err)
				}
				cfg := durabilityConfig(upstream.Addr())
				cfg.RelayCacheDirectory = j.dir

				if err := FlushOrphanedFile(t.Context(), j.path, cfg); err != nil {
					t.Errorf("FlushOrphanedFile: %v", err)
				}
				upstream.Close() // waits until everything sent has been read

				requireGone(t, j.path, j.path+FlushingSuffix, j.path+DeliveredSuffix)
				if got := readBytes(t, j.path+IncompleteSuffix); !bytes.Equal(got, data) {
					t.Errorf("parked journal = %d bytes, want %d unchanged", len(got), len(data))
				}
				var received int
				for range upstream.receivedMsgs {
					received++
				}
				if received != sess.sent {
					t.Errorf("upstream received %d records, want the %d whole ones", received, sess.sent)
				}
				found, err := ScanOrphans(cfg)
				if err != nil || len(found) != 0 {
					t.Errorf("next scan found %v (%v), want nothing", found, err)
				}
			})
		}
	}
}

// A torn record does not stop the acknowledgement wait: an upstream that does
// not commit the session leaves the journal for another attempt.
func TestFlushOfTornJournalIsRetriedWithoutAcknowledgement(t *testing.T) {
	j, data := tornJournal(t, []byte{0}, ioAccept(), secTtyout("a"), exitMsg())
	addr := startAckServer(t, ackAcceptThenClose)
	cfg := durabilityConfig(addr)
	cfg.RelayCacheDirectory = j.dir

	if err := FlushOrphanedFile(t.Context(), j.path, cfg); err == nil {
		t.Error("flush succeeded without a commit point")
	}
	if got := readBytes(t, filepath.Clean(j.path)); !bytes.Equal(got, data) {
		t.Errorf("journal = %d bytes, want %d unchanged", len(got), len(data))
	}
}

// ackAcceptThenClose gives an I/O session its log_id, reads to the exit and
// closes without a commit point.
func ackAcceptThenClose(proc protocol.Processor) {
	for {
		msg, err := proc.ReadClientMessage()
		if err != nil || msg.GetExitMsg() != nil {
			return
		}
		if msg.GetAcceptMsg() != nil {
			if err := proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}); err != nil {
				return
			}
		}
	}
}
