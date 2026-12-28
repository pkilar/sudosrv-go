// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/record_delivery_test.go
package relay

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"testing"
	"time"
	"uuid"

	"google.golang.org/protobuf/proto"
)

func rejectRecord() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000000, TvNsec: 7},
		Reason:     "user NOT in sudoers",
		InfoMsgs:   identified(&pb.InfoMessage{Key: "submituser", Value: &pb.InfoMessage_Strval{Strval: "mallory"}}),
	}}}
}

func alertRecord() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1700000001},
		Reason:    "3 incorrect password attempts",
	}}}
}

func records() map[string]*pb.ClientMessage {
	return map[string]*pb.ClientMessage{"reject": rejectRecord(), "alert": alertRecord()}
}

// collect reads a whole exchange and reports what it carried.
func collect(got chan<- []*pb.ClientMessage) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		var msgs []*pb.ClientMessage
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				got <- msgs
				return
			}
			msgs = append(msgs, msg)
		}
	}
}

// requireDeliveredOnce fails unless exactly one exchange reached the upstream
// and it carried want and nothing else. Call it once delivery is over.
func requireDeliveredOnce(t *testing.T, got <-chan []*pb.ClientMessage, want *pb.ClientMessage) {
	t.Helper()
	select {
	case msgs := <-got:
		if len(msgs) != 1 || !proto.Equal(msgs[0], want) {
			t.Errorf("upstream got %v, want only %v", msgs, want)
		}
	case <-time.After(secWait):
		t.Fatal("nothing reached the upstream")
	}
	if n := len(got); n != 0 {
		t.Errorf("the upstream got %d further exchanges", n)
	}
}

func recordConfig(addr, dir string, attempts int) *config.RelayConfig {
	cfg := durabilityConfig(addr)
	cfg.RelayCacheDirectory = dir
	cfg.ReconnectAttempts = attempts
	cfg.MaxReconnectInterval = 10 * time.Millisecond
	return cfg
}

func forwardRecord(t *testing.T, msg *pb.ClientMessage, cfg *config.RelayConfig) *Session {
	t.Helper()
	s, err := ForwardRecord(t.Context(), uuid.NewV4(), msg, cfg)
	if err != nil {
		t.Fatalf("ForwardRecord: %v", err)
	}
	return s
}

func TestRecordIsDeliveredOnceAndRetired(t *testing.T) {
	for name, msg := range records() {
		t.Run(name, func(t *testing.T) {
			got := make(chan []*pb.ClientMessage, 4)
			addr := startExchangeUpstream(t, nil, collect(got))

			s := forwardRecord(t, msg, recordConfig(addr, t.TempDir(), -1))
			s.Wait()

			requireDeliveredOnce(t, got, msg)
			requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix, s.cacheFileName+DeliveredSuffix)
		})
	}
}

// Orphan recovery running beside the delivery must leave the record to its
// owner, or the upstream would get it twice.
func TestRecordIsDeliveredOnceBesideOrphanRecovery(t *testing.T) {
	const n = 20
	dir := t.TempDir()
	got := make(chan []*pb.ClientMessage, 3*n)
	cfg := recordConfig(startExchangeUpstream(t, nil, collect(got)), dir, -1)

	var (
		wg       sync.WaitGroup
		sessions = make(chan *Session, n)
	)
	for range n {
		wg.Go(func() {
			s, err := ForwardRecord(t.Context(), uuid.NewV4(), rejectRecord(), cfg)
			if err != nil {
				t.Errorf("ForwardRecord: %v", err)
				return
			}
			sessions <- s
		})
		wg.Go(func() {
			if err := RecoverOrphans(t.Context(), cfg); err != nil {
				t.Errorf("RecoverOrphans: %v", err)
			}
		})
	}
	wg.Wait()
	close(sessions)
	for s := range sessions {
		s.Wait()
	}

	// Each record has one delivery: a session claims its journal before it
	// creates it, so recovery never sees one without an owner.
	for range n {
		select {
		case <-got:
		case <-time.After(secWait):
			t.Fatal("a record never reached the upstream")
		}
	}
	if extra := len(got); extra != 0 {
		t.Errorf("%d records were delivered twice", extra)
	}
}

func TestRecordSurvivesRestartWhileUpstreamIsDown(t *testing.T) {
	for name, msg := range records() {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, shutdown := context.WithCancel(t.Context())
			defer shutdown()
			s, err := ForwardRecord(ctx, uuid.NewV4(), msg, recordConfig(freeAddrNoListener(t), dir, -1))
			if err != nil {
				t.Fatalf("ForwardRecord: %v", err)
			}
			shutdown()
			s.Wait()
			if kept := wholeRecords(t, s.cacheFileName); len(kept) != 1 || !proto.Equal(kept[0], msg) {
				t.Fatalf("journal holds %v, want %v", kept, msg)
			}

			got := make(chan []*pb.ClientMessage, 4)
			cfg := recordConfig(startExchangeUpstream(t, nil, collect(got)), dir, -1)
			if err := RecoverOrphans(t.Context(), cfg); err != nil {
				t.Fatalf("RecoverOrphans: %v", err)
			}

			requireDeliveredOnce(t, got, msg)
			requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix)
		})
	}
}

func TestRecordRefusedByUpstreamIsParked(t *testing.T) {
	replies := map[string]exchange{
		"error":                    takeThenReply(errorReply("error logging reject event")),
		"abort":                    takeThenReply(abortReply("server shutting down")),
		"error before it has read": refuseAtOnce(errorReply("invalid RejectMessage")),
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			for kind, msg := range records() {
				t.Run(kind, func(t *testing.T) {
					addr := startExchangeUpstream(t, nil, reply)

					s := forwardRecord(t, msg, recordConfig(addr, t.TempDir(), -1))
					s.Wait()

					requireGone(t, s.cacheFileName)
					if kept := wholeRecords(t, s.cacheFileName+RejectedSuffix); len(kept) != 1 || !proto.Equal(kept[0], msg) {
						t.Errorf("parked journal holds %v, want %v", kept, msg)
					}
				})
			}
		})
	}
}

func TestRecordIsSentAgainAfterReset(t *testing.T) {
	got := make(chan []*pb.ClientMessage, 4)
	addr := startExchangeUpstream(t, nil, reset(t), collect(got))
	msg := rejectRecord()

	s := forwardRecord(t, msg, recordConfig(addr, t.TempDir(), -1))
	s.Wait()

	requireDeliveredOnce(t, got, msg)
	requireGone(t, s.cacheFileName, s.cacheFileName+RejectedSuffix)
}

func TestRecordIsKeptWhenAttemptsRunOut(t *testing.T) {
	addr := startExchangeUpstream(t, nil, reset(t))
	msg := alertRecord()

	s := forwardRecord(t, msg, recordConfig(addr, t.TempDir(), 1))
	s.Wait()

	if kept := wholeRecords(t, s.cacheFileName); len(kept) != 1 || !proto.Equal(kept[0], msg) {
		t.Errorf("journal holds %v, want %v", kept, msg)
	}
}

// The sender must not be told a record is stored when its directory could not be
// synced, but the record is in the journal and still goes upstream.
func TestRecordThatCannotBeSyncedIsReportedAndStillSent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open any directory")
	}
	dir := t.TempDir()
	// Entries can be created and removed, but the directory cannot be opened.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	got := make(chan []*pb.ClientMessage, 4)
	addr := startExchangeUpstream(t, nil, collect(got))
	ctx, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	id := uuid.NewV4()
	msg := rejectRecord()

	_, err := ForwardRecord(ctx, id, msg, recordConfig(addr, dir, -1))

	if !errors.Is(err, os.ErrPermission) {
		t.Errorf("error = %v, want the failed directory sync", err)
	}
	requireDeliveredOnce(t, got, msg)
	// Nothing is returned to wait on, so wait for the runner to let go.
	path := filepath.Join(dir, id.String()+".log")
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(secWait)
	for {
		if _, owned := ownedJournals.Load(journalKey(path)); !owned {
			break
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("journal is still owned")
		}
	}
	requireGone(t, path, path+FailedSuffix)
}

// The sender is refused, but what it reported has happened: the journal stays
// until the upstream has it. A shutdown while the upstream is being probed must
// find it already written.
func TestRequireUpstreamRefusesRecordButKeepsIt(t *testing.T) {
	for name, msg := range records() {
		for _, when := range []string{"upstream down", "shutting down"} {
			t.Run(name+"/"+when, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "cache")
				cfg := recordConfig(freeAddrNoListener(t), dir, -1)
				cfg.RequireUpstream = true
				ctx, shutdown := context.WithCancel(t.Context())
				defer shutdown()
				if when == "shutting down" {
					shutdown()
				}

				s, err := ForwardRecord(ctx, uuid.NewV4(), msg, cfg)

				if s == nil || !errors.Is(err, ErrUpstreamUnreachable) {
					t.Fatalf("got (%v, %v), want a session and ErrUpstreamUnreachable", s, err)
				}
				shutdown()
				s.Wait()
				if kept := wholeRecords(t, s.cacheFileName); len(kept) != 1 || !proto.Equal(kept[0], msg) {
					t.Fatalf("journal holds %v, want %v", kept, msg)
				}

				got := make(chan []*pb.ClientMessage, 4)
				up := recordConfig(startExchangeUpstream(t, nil, collect(got)), dir, -1)
				up.RequireUpstream = true
				if err := RecoverOrphans(t.Context(), up); err != nil {
					t.Fatalf("RecoverOrphans: %v", err)
				}
				requireDeliveredOnce(t, got, msg)
				requireGone(t, s.cacheFileName, s.cacheFileName+FlushingSuffix)
			})
		}
	}
}

// A record that cannot be journalled is an error of its own, not a refusal that
// implies it was kept.
func TestRequireUpstreamReportsAJournalThatCannotBeWritten(t *testing.T) {
	notADirectory := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(notADirectory, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg := recordConfig(freeAddrNoListener(t), notADirectory, -1)
	cfg.RequireUpstream = true

	s, err := ForwardRecord(t.Context(), uuid.NewV4(), rejectRecord(), cfg)

	if s != nil || err == nil || errors.Is(err, ErrUpstreamUnreachable) {
		t.Errorf("got (%v, %v), want a journal error", s, err)
	}
}

func TestForwardRecordTakesOnlyRejectsAndAlerts(t *testing.T) {
	others := map[string]*pb.ClientMessage{
		"nothing":         nil,
		"no type":         {},
		"I/O accept":      ioAccept(),
		"event accept":    eventOnlyAccept(),
		"exit":            exitMsg(),
		"terminal output": secTtyout("x"),
		"hello":           {Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "c"}}},
	}
	for name, msg := range others {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "cache")

			if s, err := ForwardRecord(t.Context(), uuid.NewV4(), msg, noFlushConfig(dir)); err == nil {
				t.Errorf("got session %v, want an error", s)
			}
			requireGone(t, dir)
		})
	}
}

// A record journal is complete: it must not be reopened for more, whether by a
// restart or by another record under the same name.
func TestRecordJournalTakesNothingMore(t *testing.T) {
	dir := t.TempDir()
	id := uuid.NewV4()
	cfg := recordConfig(freeAddrNoListener(t), dir, 0)
	s, err := ForwardRecord(t.Context(), id, rejectRecord(), cfg)
	if err != nil {
		t.Fatalf("ForwardRecord: %v", err)
	}
	if _, err := s.HandleClientMessage(alertRecord()); err == nil {
		t.Error("the session took another message")
	}
	s.Wait()
	want := readBytes(t, s.cacheFileName)

	if _, err := restart(t, dir, id); err == nil {
		t.Error("restart of a record journal succeeded")
	}
	if _, err := ForwardRecord(t.Context(), id, alertRecord(), cfg); err == nil {
		t.Error("a second record took the same journal")
	}
	if got := readBytes(t, s.cacheFileName); string(got) != string(want) {
		t.Errorf("journal changed from %d to %d bytes", len(want), len(got))
	}
}
