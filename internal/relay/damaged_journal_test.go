// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// received collects what an upstream was sent, over every connection.
type received struct {
	mu   sync.Mutex
	msgs []*pb.ClientMessage
}

// upstream starts a server that acknowledges as sudo_logsrvd does and keeps
// what it receives.
func (r *received) upstream(t *testing.T) string {
	t.Helper()
	return startExchangeUpstream(t, nil, func(proc protocol.Processor, _ net.Conn) {
		var io bool
		var elapsed time.Duration
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.msgs = append(r.msgs, msg)
			r.mu.Unlock()
			if err := ackIO(proc, msg, &elapsed); err != nil {
				return
			}
			if accept := msg.GetAcceptMsg(); accept != nil && accept.GetExpectIobufs() {
				io = true
				_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			}
			if msg.GetExitMsg() != nil && io {
				_ = proc.WriteServerMessage(commitPointMsg(1 << 40))
			}
		}
	})
}

// requireExactly fails unless the upstream was sent want and nothing else. The
// upstream may still be reading when a flush returns, so it waits for that many.
func (r *received) requireExactly(t *testing.T, want []*pb.ClientMessage) {
	t.Helper()
	got := func() []*pb.ClientMessage {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.Clone(r.msgs)
	}
	for deadline := time.Now().Add(5 * time.Second); len(got()) < len(want) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond) // the records are in flight
	}
	if msgs := got(); !slices.EqualFunc(msgs, want, func(a, b *pb.ClientMessage) bool { return proto.Equal(a, b) }) {
		t.Errorf("upstream was sent %d records %v, want %d", len(msgs), msgs, len(want))
	}
}

func recordBytes(t *testing.T, msgs ...*pb.ClientMessage) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, m := range msgs {
		if err := writeProtoMessage(&b, m); err != nil {
			t.Fatalf("writeProtoMessage: %v", err)
		}
	}
	return b.Bytes()
}

func framed(payload ...byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
}

// damagedContent is every way a record can be unreadable with more behind it.
func damagedContent() map[string][]byte {
	return map[string][]byte{
		"length over the limit": {0xff, 0xff, 0xff, 0xff, 1, 2},
		"does not parse":        framed(0xff, 0xff, 0xff, 0xff),
		"empty record":          framed(),
		"no message type":       framed(0xa0, 0x06, 0x01), // only an unknown field
		"zeros":                 make([]byte, 64),
	}
}

// requireSentOnceAndParked flushes the journal at j three times, as three starts
// would, and checks that its readable part went up once and the file is kept.
func requireSentOnceAndParked(t *testing.T, j parkedJournal, content []byte, want []*pb.ClientMessage) {
	t.Helper()
	if err := os.WriteFile(j.path, content, 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	up := &received{}
	cfg := durabilityConfig(up.upstream(t))
	cfg.RelayCacheDirectory = j.dir

	if err := FlushOrphanedFile(quickCommits(t.Context()), j.path, cfg); err != nil {
		t.Fatalf("flush: %v", err)
	}
	requireParkedAs(t, j.path, IncompleteSuffix, content)
	for range 2 {
		if err := RecoverOrphans(quickCommits(t.Context()), cfg); err != nil {
			t.Fatalf("RecoverOrphans: %v", err)
		}
	}
	up.requireExactly(t, want)
}

func TestDamagedJournalIsSentUpToTheDamageOnceAndParked(t *testing.T) {
	sessions := map[string][]*pb.ClientMessage{
		"event-only":            {eventOnlyAccept(), eventOnlyAccept(), exitMsg()},
		"I/O":                   {ioAccept(), secTtyout("one"), secTtyout("two")},
		"I/O with its exit":     {ioAccept(), secTtyout("one"), exitMsg()},
		"a lone rejected event": {rejectRecord()},
	}
	for session, msgs := range sessions {
		for kind, damage := range damagedContent() {
			for position, at := range map[string]int{"at the start": 0, "in the middle": (len(msgs) + 1) / 2, "at the end": len(msgs)} {
				t.Run(session+", "+kind+" "+position, func(t *testing.T) {
					content := slices.Concat(recordBytes(t, msgs[:at]...), damage, recordBytes(t, msgs[at:]...))
					want := msgs[:at]
					// Zeros behind the last record are a tail that was never
					// written, and damage all the same.
					requireSentOnceAndParked(t, newParkedJournal(t), content, want)
				})
			}
		}
	}
}

// What a crash leaves at the end of a journal.
func TestJournalCutShortIsSentUpToTheCutOnceAndParked(t *testing.T) {
	msgs := []*pb.ClientMessage{eventOnlyAccept(), eventOnlyAccept()}
	last := recordBytes(t, exitMsg())
	zeroFilled := slices.Clone(last)
	clear(zeroFilled[len(zeroFilled)/2:])
	tails := map[string][]byte{
		"inside the length prefix":            last[:2],
		"after the length prefix":             last[:4],
		"inside the record":                   last[:len(last)-1],
		"zero-filled from inside the record":  slices.Concat(zeroFilled, make([]byte, 4096)),
		"zero-filled after the length prefix": slices.Concat(last[:4], make([]byte, 4096)),
	}
	for name, tail := range tails {
		t.Run(name, func(t *testing.T) {
			content := slices.Concat(recordBytes(t, msgs...), tail)
			requireSentOnceAndParked(t, newParkedJournal(t), content, msgs)
		})
	}
}

// faultyReader fails once it has handed out failAfter bytes.
type faultyReader struct {
	*bytes.Reader
	failAfter int64
}

func (f faultyReader) Read(p []byte) (int, error) {
	at, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	if at >= f.failAfter {
		return 0, syscall.EIO
	}
	return f.Reader.Read(p[:min(int64(len(p)), f.failAfter-at)])
}

// A read that fails says nothing about the content: the journal is retried, and
// since it is read through before anything is sent, the upstream gets it once.
func TestJournalThatCannotBeReadIsRetriedWithNothingSent(t *testing.T) {
	msgs := []*pb.ClientMessage{eventOnlyAccept(), eventOnlyAccept(), exitMsg()}
	for name, failAfter := range map[string]int64{
		"at once":                 0,
		"inside a length prefix":  int64(len(recordBytes(t, msgs[0]))) + 2,
		"between records":         int64(len(recordBytes(t, msgs[:2]...))),
		"inside the last message": int64(len(recordBytes(t, msgs...))) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			j := newParkedJournal(t, msgs...)
			content := readBytes(t, j.path)
			up := &received{}
			cfg := durabilityConfig(up.upstream(t))
			connect := func() protocol.Processor {
				proc, err := connectToUpstream(t.Context(), cfg)
				if err != nil {
					t.Fatalf("connect: %v", err)
				}
				t.Cleanup(func() { _ = proc.Close() })
				return proc
			}

			err := flushRecords(t.Context(), connect(), faultyReader{bytes.NewReader(content), failAfter}, j.path, cfg)
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("flush = %v, want EIO", err)
			}
			requireKeptForRetry(t, j, content)

			if err := flushRecords(t.Context(), connect(), bytes.NewReader(content), j.path, cfg); err != nil {
				t.Fatalf("flush once the error cleared: %v", err)
			}
			requireGone(t, j.path, j.path+IncompleteSuffix)
			up.requireExactly(t, msgs)
		})
	}
}

// A real read error, not a stand-in: a directory opens and cannot be read.
func TestUnreadableJournalIsNotParked(t *testing.T) {
	j := newParkedJournal(t)
	if err := os.Remove(j.path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := os.Mkdir(j.path, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	up := &received{}
	cfg := durabilityConfig(up.upstream(t))
	proc, err := connectToUpstream(t.Context(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = proc.Close() })

	if err := flushFile(t.Context(), proc, j.path, cfg); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("flush = %v, want EISDIR", err)
	}
	requireGone(t, j.path+IncompleteSuffix, j.path+RejectedSuffix)
}
