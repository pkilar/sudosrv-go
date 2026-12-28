// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/relay_record_test.go
package connection

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

const relayWait = 10 * time.Second

// capturingUpstream is a log server that keeps what each connection sent it,
// ClientHello excluded.
type capturingUpstream struct {
	addr     string
	sessions chan []*pb.ClientMessage
}

func startCapturingUpstream(t *testing.T) *capturingUpstream {
	t.Helper()
	return startCapturingUpstreamAt(t, "127.0.0.1:0")
}

func startCapturingUpstreamAt(t *testing.T, addr string) *capturingUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	up := &capturingUpstream{addr: ln.Addr().String(), sessions: make(chan []*pb.ClientMessage, 8)}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { up.serve(conn) })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return up
}

func (up *capturingUpstream) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(relayWait)); err != nil {
		return
	}
	proc := protocol.NewProcessor(conn, conn)
	if _, err := proc.ReadClientMessage(); err != nil {
		return
	}
	hello := &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{}}}
	if err := proc.WriteServerMessage(hello); err != nil {
		return
	}
	var got []*pb.ClientMessage
	for {
		msg, err := proc.ReadClientMessage()
		if err != nil {
			break
		}
		got = append(got, msg)
	}
	up.sessions <- got
}

// only returns what the single connection made to the upstream carried.
func (up *capturingUpstream) only(t *testing.T) []*pb.ClientMessage {
	t.Helper()
	select {
	case got := <-up.sessions:
		return got
	case <-time.After(relayWait):
		t.Fatal("nothing reached the upstream")
		return nil
	}
}

func relayRecordConfig(upstream, cacheDir string) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Mode: "relay"},
		Relay: config.RelayConfig{
			UpstreamHost:         upstream,
			RelayCacheDirectory:  cacheDir,
			ConnectTimeout:       2 * time.Second,
			ResponseTimeout:      2 * time.Second,
			ReconnectAttempts:    -1,
			MaxReconnectInterval: time.Second,
		},
	}
}

// deadUpstream is an address nothing listens on.
func deadUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

// standaloneRecord is a message that is a whole exchange by itself, with the
// error a client gets when it cannot be stored.
type standaloneRecord struct {
	msg             *pb.ClientMessage
	storeFail       string
	requireUpstream bool
}

// standaloneRecords are the records of each kind.
func standaloneRecords() map[string]standaloneRecord {
	info := []*pb.InfoMessage{
		strInfo("submituser", "mallory"),
		strInfo("submithost", "web1"),
		strInfo("runuser", "root"),
		strInfo("command", "/bin/sh"),
		listInfo("runargv", "sh", "-c", "id\n"),
	}
	return map[string]standaloneRecord{
		"reject": {
			msg: &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
				SubmitTime: &pb.TimeSpec{TvSec: 1700000000, TvNsec: 5},
				Reason:     "user NOT in sudoers",
				InfoMsgs:   info,
			}}},
			storeFail: "error logging reject event",
		},
		"alert": {
			msg: &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
				AlertTime: &pb.TimeSpec{TvSec: 1700000001},
				Reason:    "3 incorrect password attempts",
				InfoMsgs:  info,
			}}},
			storeFail: "error logging alert event",
		},
		"alert without details": {
			msg: &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
				AlertTime: &pb.TimeSpec{TvSec: 1700000002},
				Reason:    "policy plugin failed",
			}}},
			storeFail: "error logging alert event",
		},
	}
}

func clientHello() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "Sudoers 1.9.17"}}}
}

func cacheEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read cache directory: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// journalFiles drops from names the records of who sent each journal.
func journalFiles(names []string) []string {
	return slices.DeleteFunc(names, func(name string) bool { return strings.HasSuffix(name, ".peer.jsonl") })
}

// waitForEmptyCache waits for the delivered journal to be retired, which
// happens after the upstream has closed and nothing signals.
func waitForEmptyCache(t *testing.T, dir string) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(relayWait)
	for len(cacheEntries(t, dir)) != 0 {
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatalf("journal was not retired: %v", cacheEntries(t, dir))
		}
	}
}

func requireOnly(t *testing.T, got []*pb.ClientMessage, want *pb.ClientMessage) {
	t.Helper()
	if len(got) != 1 || !proto.Equal(got[0], want) {
		t.Fatalf("got %v, want only %v", got, want)
	}
}

func TestRelayForwardsRejectsAndAlerts(t *testing.T) {
	for name, record := range standaloneRecords() {
		t.Run(name, func(t *testing.T) {
			up := startCapturingUpstream(t)
			cache := t.TempDir()
			before := countSessions()
			lh := startHandler(t, relayRecordConfig(up.addr, cache), nil)

			lh.send(t, clientHello())
			lh.reply(t)
			lh.send(t, record.msg)

			requireOnly(t, up.only(t), record.msg)
			waitForEmptyCache(t, cache)
			if n := len(up.sessions); n != 0 {
				t.Errorf("the upstream got %d further connections", n)
			}
			if after := countSessions(); after != before {
				t.Errorf("session counts changed from %+v to %+v; a record is not a session", before, after)
			}
			if n := lh.registry.Len(); n != 0 {
				t.Errorf("registry lists %d sessions, want none", n)
			}
		})
	}
}

// The upstream here is this server in local mode, over the same wire.
func TestRelayedRejectIsStoredByALocalUpstream(t *testing.T) {
	logDir, cache := t.TempDir(), t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { NewHandler(conn, localRejectConfig(logDir)).Handle() })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, relayRecordConfig(ln.Addr().String(), cache), nil)

	if _, err := h.processMessage(rejectFor("command not allowed")); err != nil {
		t.Fatalf("reject: %v", err)
	}

	waitForEmptyCache(t, cache)
	reasons := recordReasons(t, logDir)
	if len(reasons) != 1 {
		t.Fatalf("upstream holds %d records, want 1: %v", len(reasons), reasons)
	}
	for path, reason := range reasons {
		if reason != "command not allowed" {
			t.Errorf("%s records %q", path, reason)
		}
	}
}

// journalled returns the messages of the only journal in dir.
func journalled(t *testing.T, dir string) []*pb.ClientMessage {
	t.Helper()
	names := journalFiles(cacheEntries(t, dir))
	if len(names) != 1 || filepath.Ext(names[0]) != ".log" {
		t.Fatalf("cache directory holds %v, want one journal", names)
	}
	f, err := os.Open(filepath.Join(dir, names[0]))
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	defer f.Close()
	proc := protocol.NewProcessor(f, io.Discard)
	var msgs []*pb.ClientMessage
	for {
		msg, err := proc.ReadClientMessage()
		if errors.Is(err, io.EOF) {
			return msgs
		}
		if err != nil {
			t.Fatalf("read journal: %v", err)
		}
		msgs = append(msgs, msg)
	}
}

func TestRelayJournalsRecordBeforeReturningWithUpstreamDown(t *testing.T) {
	for name, record := range standaloneRecords() {
		t.Run(name, func(t *testing.T) {
			cache := filepath.Join(t.TempDir(), "not", "yet", "there")
			h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, relayRecordConfig(deadUpstream(t), cache), nil)

			resp, err := h.processMessage(record.msg)

			if resp != nil || err != nil {
				t.Fatalf("got (%v, %v), want no reply and no error", resp, err)
			}
			requireOnly(t, journalled(t, cache), record.msg)
		})
	}
}

func TestRelayTellsClientWhenRecordCannotBeJournalled(t *testing.T) {
	cases := standaloneRecords()
	for name, record := range standaloneRecords() {
		record.requireUpstream = true
		cases[name+" with require_upstream"] = record
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			blocker := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(blocker, nil, 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			events := eventRecordsToFile(t)
			failures := metrics.Global.GetMessageErrors()
			cfg := relayRecordConfig(deadUpstream(t), filepath.Join(blocker, "cache"))
			cfg.Relay.RequireUpstream = record.requireUpstream
			lh := startHandler(t, cfg, nil)

			lh.send(t, record.msg)

			if got := lh.reply(t).GetError(); got != record.storeFail {
				t.Errorf("client was told %q, want %q", got, record.storeFail)
			}
			lh.expectClosed(t)
			lh.expectReturned(t)
			if got := metrics.Global.GetMessageErrors(); got <= failures {
				t.Errorf("message errors stayed at %d", got)
			}
			// The local event log still names what was refused.
			if got := events(); len(got) != 1 {
				t.Errorf("event log holds %d records, want 1: %v", len(got), got)
			}
		})
	}
}

func TestRelayRequireUpstreamRefusesRecordsButStillDeliversThem(t *testing.T) {
	for name, record := range standaloneRecords() {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			addr := deadUpstream(t)
			cfg := relayRecordConfig(addr, cache)
			cfg.Relay.RequireUpstream = true
			lh := startHandler(t, cfg, nil)

			lh.send(t, record.msg)

			want := (&Handler{conn: &mockConnForRuncwd{}}).refuseUnauditable().GetError()
			if got := lh.reply(t).GetError(); got != want {
				t.Errorf("client was told %q, want %q", got, want)
			}
			lh.expectClosed(t)
			// Delivery renames the journal while it tries; only the count is
			// stable until the upstream is there.
			if names := journalFiles(cacheEntries(t, cache)); len(names) != 1 {
				t.Errorf("cache directory holds %v, want one journal", names)
			}

			up := startCapturingUpstreamAt(t, addr)
			requireOnly(t, up.only(t), record.msg)
			waitForEmptyCache(t, cache)
			if n := len(up.sessions); n != 0 {
				t.Errorf("the upstream got %d further exchanges", n)
			}
		})
	}
}

func TestRelayRequireUpstreamForwardsRecordsWhenUpstreamIsUp(t *testing.T) {
	up := startCapturingUpstream(t)
	cache := t.TempDir()
	cfg := relayRecordConfig(up.addr, cache)
	cfg.Relay.RequireUpstream = true
	h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, cfg, nil)
	msg := standaloneRecords()["reject"].msg

	if resp, err := h.processMessage(msg); resp != nil || err != nil {
		t.Fatalf("got (%v, %v), want no reply and no error", resp, err)
	}

	// The first connection is the reachability check, which sends nothing.
	got := [][]*pb.ClientMessage{up.only(t), up.only(t)}
	slices.SortFunc(got, func(a, b []*pb.ClientMessage) int { return len(a) - len(b) })
	if len(got[0]) != 0 {
		t.Errorf("the check sent %v", got[0])
	}
	requireOnly(t, got[1], msg)
	waitForEmptyCache(t, cache)
}

// A connection gets one record: what follows it must not reach the journal
// directory, whichever pair is sent.
func TestRelayJournalsNothingAfterTheRecord(t *testing.T) {
	for first, a := range standaloneRecords() {
		for second, b := range standaloneRecords() {
			t.Run(first+" then "+second, func(t *testing.T) {
				cache := t.TempDir()
				h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, relayRecordConfig(deadUpstream(t), cache), nil)
				if _, err := h.processMessage(a.msg); err != nil {
					t.Fatalf("first: %v", err)
				}

				if _, err := h.processMessage(b.msg); err == nil {
					t.Error("second record was taken")
				}

				requireOnly(t, journalled(t, cache), a.msg)
			})
		}
	}
}

func TestLocalModeKeepsAlertsAndRejectsOutOfTheRelayCache(t *testing.T) {
	for name, record := range standaloneRecords() {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			cfg := localRejectConfig(t.TempDir())
			cfg.Relay.RelayCacheDirectory = cache
			h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, cfg, nil)

			if resp, err := h.processMessage(record.msg); resp != nil || err != nil {
				t.Fatalf("got (%v, %v), want no reply and no error", resp, err)
			}

			if names := cacheEntries(t, cache); len(names) != 0 {
				t.Errorf("relay cache holds %v", names)
			}
			want := 0
			if record.msg.GetRejectMsg() != nil {
				want = 1
			}
			if got := recordReasons(t, cfg.LocalStorage.LogDirectory); len(got) != want {
				t.Errorf("local store holds %d records, want %d", len(got), want)
			}
		})
	}
}
