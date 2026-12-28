package logshell

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// ioTakes stores an I/O session the way a server does: it assigns a log id and
// commits once it has the exit.
func ioTakes(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
	for {
		msg, err := s.read(n, p)
		if err != nil {
			return
		}
		var reply *pb.ServerMessage
		switch {
		case msg.GetAcceptMsg().GetExpectIobufs():
			reply = &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}
		case msg.GetExitMsg() != nil:
			reply = &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{}}}
		default:
			continue
		}
		if err := p.WriteServerMessage(reply); err != nil {
			return
		}
	}
}

func ioAccept() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{InfoMsgs: ownSubmitter(), ExpectIobufs: true}}}
}

// ownSubmitter is what ties a journal to the account that runs the tests, as
// delivery requires of one that root does not own.
func ownSubmitter() []*pb.InfoMessage {
	return []*pb.InfoMessage{numInfo("submituid", int64(os.Getuid()))}
}

// spoolFile writes a journal of the given name and returns its path.
func spoolFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func spoolConfig(dir string, addr string) *Config {
	cfg := transportConfig(addr)
	cfg.Server.JournalDirectory = dir
	return cfg
}

func deliverNow(t *testing.T, cfg *Config) (SpoolResult, string) {
	t.Helper()
	var lines []string
	res, err := DeliverSpool(t.Context(), cfg, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatal(err)
	}
	return res, strings.Join(lines, "\n")
}

func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, path := range journalFiles(t, dir) {
		full := path
		if !filepath.IsAbs(full) {
			full = filepath.Join(dir, path)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		got[filepath.Base(full)] = string(data)
	}
	return got
}

func TestSpoolDeliverySendsWhatSessionsLeftBehind(t *testing.T) {
	for name, tc := range map[string]struct {
		file string
		msgs []*pb.ClientMessage
	}{
		"undelivered I/O session":  {"logsh-a.v2.journal.undelivered", []*pb.ClientMessage{ioAccept(), exitMsg()}},
		"undelivered, older logsh": {"logsh-b.journal.undelivered", []*pb.ClientMessage{eventAccept(), exitMsg()}},
		"orphaned event-only":      {"logsh-c.v2.journal", []*pb.ClientMessage{eventAccept()}},
		"orphaned, finished I/O":   {"logsh-d.v2.journal", []*pb.ClientMessage{ioAccept(), exitMsg()}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newScriptedServer(t, ioTakes)
			dir := t.TempDir()
			spoolFile(t, dir, tc.file, framed(t, tc.msgs...))
			res, report := deliverNow(t, spoolConfig(dir, srv.addr))
			if res != (SpoolResult{Delivered: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			if got := srv.received(0); len(got) != len(tc.msgs) {
				t.Errorf("server received %v", got)
			}
			if left := journalFiles(t, dir); len(left) != 0 {
				t.Errorf("spool still holds %v", left)
			}
		})
	}
}

// What was not acknowledged stays, and goes on the next run.
func TestSpoolDeliveryTriesAgain(t *testing.T) {
	for name, script := range map[string]func(int, *scriptedServer, protocol.Processor, net.Conn){
		"shutting down": answers(errorReply(logsrvclient.ShutdownReason)),
		"no server":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			addr := unreachableServer
			if script != nil {
				addr = newScriptedServer(t, script).addr
			}
			dir := t.TempDir()
			spoolFile(t, dir, "logsh-a.v2.journal.undelivered", framed(t, ioAccept(), exitMsg()))
			before := contents(t, dir)

			res, report := deliverNow(t, spoolConfig(dir, addr))
			if res != (SpoolResult{Failed: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			after := contents(t, dir)
			if len(after) != 1 || after["logsh-a.v2.journal.undelivered"] != before["logsh-a.v2.journal.undelivered"] {
				t.Fatalf("the journal did not stay as it was: %v", journalFiles(t, dir))
			}

			res, report = deliverNow(t, spoolConfig(dir, newScriptedServer(t, ioTakes).addr))
			if res != (SpoolResult{Delivered: 1}) || len(journalFiles(t, dir)) != 0 {
				t.Fatalf("second run: %+v: %s", res, report)
			}
		})
	}
}

// Without the server's acknowledgement nothing is removed, whatever it did
// instead.
func TestSpoolDeliveryNeverRemovesUnacknowledged(t *testing.T) {
	silent := func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) }
	for name, tc := range map[string]struct {
		script func(int, *scriptedServer, protocol.Processor, net.Conn)
		suffix string
	}{
		"refused":            {answers(errorReply("no")), journalRejected},
		"never acknowledged": {silent, journalIndeterminate},
		"log id then closed": {func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
			_, _ = s.read(n, p)
			_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			_, _ = s.read(n, p)
		}, journalIndeterminate},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := framed(t, ioAccept(), exitMsg())
			spoolFile(t, dir, "logsh-a.v2.journal.undelivered", data)
			res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, tc.script).addr))
			if res != (SpoolResult{Failed: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			got := contents(t, dir)
			if len(got) != 1 || got["logsh-a.v2.journal"+tc.suffix] != string(data) {
				t.Fatalf("spool holds %v, want the journal kept as %s", journalFiles(t, dir), tc.suffix)
			}
		})
	}
}

// A journal being written is not a leftover, and one delivery does not take
// another's.
func TestSpoolDeliveryLeavesHeldJournalsAlone(t *testing.T) {
	srv := newScriptedServer(t, takes)
	dir := t.TempDir()
	cfg := spoolConfig(dir, srv.addr)

	live, err := newJournalSink(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	if _, err := live.Start(t.Context(), eventAccept()); err != nil {
		t.Fatal(err)
	}

	res, report := deliverNow(t, cfg)
	if res != (SpoolResult{InUse: 1}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
	if err := FlushJournal(t.Context(), live.path, cfg); !errors.Is(err, ErrJournalInUse) {
		t.Errorf("FlushJournal = %v, want ErrJournalInUse", err)
	}
	if err := live.Send(exitMsg()); err != nil {
		t.Fatal(err)
	}
	if got := contents(t, dir)[filepath.Base(live.path)]; got != string(framed(t, eventAccept(), exitMsg())) {
		t.Errorf("the live journal was disturbed: %q", got)
	}

	// Its own session delivers it while still holding it.
	if err := live.Finish(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if left := journalFiles(t, dir); len(left) != 0 {
		t.Errorf("spool still holds %v", left)
	}
}

// The lock goes when the writer does, so a journal it left is delivered.
func TestSpoolDeliveryTakesAJournalOnceItsWriterIsGone(t *testing.T) {
	dir := t.TempDir()
	cfg := spoolConfig(dir, newScriptedServer(t, takes).addr)
	gone, err := newJournalSink(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gone.Start(t.Context(), eventAccept()); err != nil {
		t.Fatal(err)
	}
	if err := gone.Close(); err != nil {
		t.Fatal(err)
	}
	if res, report := deliverNow(t, cfg); res != (SpoolResult{Delivered: 1}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
}

func TestSpoolDeliveryLeavesWhatNeedsAPerson(t *testing.T) {
	srv := newScriptedServer(t, takes)
	dir := t.TempDir()
	data := framed(t, eventAccept(), exitMsg())
	names := []string{
		"logsh-a.journal", // written by an earlier logsh, perhaps still being written
		"logsh-b.v2.journal.flushing",
		"logsh-c.v2.journal.indeterminate",
		"logsh-d.v2.journal.incomplete",
		"logsh-e.v2.journal.corrupt",
		"logsh-f.v2.journal.rejected",
		"logsh-g.v2.journal.delivered",
	}
	for _, name := range names {
		spoolFile(t, dir, name, data)
	}
	spoolFile(t, dir, "logsh-h.v2.journal.new", nil)
	before := contents(t, dir)

	res, report := deliverNow(t, spoolConfig(dir, srv.addr))
	if res != (SpoolResult{Waiting: len(names)}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
	after := contents(t, dir)
	for name, was := range before {
		if after[name] != was {
			t.Errorf("%s was changed", name)
		}
	}
	for _, name := range names {
		if !strings.Contains(report, name) {
			t.Errorf("%s was not reported: %s", name, report)
		}
	}
	if got := srv.received(0); len(got) != 0 {
		t.Errorf("sent %v", got)
	}
}

// An unfinished I/O session cannot be acknowledged, and is set aside as what it
// is rather than as corrupt.
func TestSpoolDeliverySetsAsideAnUnfinishedSession(t *testing.T) {
	dir := t.TempDir()
	spoolFile(t, dir, "logsh-a.v2.journal", framed(t, ioAccept()))
	res, report := deliverNow(t, spoolConfig(dir, unreachableServer))
	if res != (SpoolResult{Failed: 1}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
	if got := journalFiles(t, dir); len(got) != 1 || !strings.HasSuffix(got[0], "logsh-a.v2.journal.incomplete") {
		t.Fatalf("spool holds %v", got)
	}
}

// Every account that is recorded can write to the spool, so what a name leads
// to is not taken on trust, and no name is written over.
func TestSpoolDeliveryDoesNotFollowOrOverwrite(t *testing.T) {
	data := framed(t, eventAccept(), exitMsg())

	t.Run("a symlink and a fifo", func(t *testing.T) {
		srv := newScriptedServer(t, takes)
		dir := t.TempDir()
		victim := spoolFile(t, t.TempDir(), "victim", data)
		if err := os.Symlink(victim, filepath.Join(dir, "logsh-a.v2.journal")); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(dir, "logsh-b.v2.journal"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, report := deliverNow(t, spoolConfig(dir, srv.addr))
		if res != (SpoolResult{Waiting: 2}) {
			t.Fatalf("result = %+v: %s", res, report)
		}
		if got := srv.received(0); len(got) != 0 {
			t.Errorf("sent %v", got)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != string(data) {
			t.Errorf("the link target was touched: %v", err)
		}
		// Nor does the flush of one journal by name.
		for _, name := range []string{"logsh-a.v2.journal", "logsh-b.v2.journal"} {
			if err := FlushJournal(t.Context(), filepath.Join(dir, name), spoolConfig(dir, srv.addr)); err == nil {
				t.Errorf("FlushJournal(%s) succeeded", name)
			}
			if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
				t.Errorf("%s was claimed: %v", name, err)
			}
		}
		if got := srv.received(0); len(got) != 0 {
			t.Errorf("sent %v", got)
		}
	})

	for name, suffix := range map[string]string{"claim": journalFlushing, "park": journalRejected} {
		t.Run(name+" name already in use", func(t *testing.T) {
			srv := newScriptedServer(t, answers(errorReply("no")))
			dir := t.TempDir()
			journal := spoolFile(t, dir, "logsh-a.v2.journal", data)
			other := journal + suffix
			if err := os.WriteFile(other, []byte("another record"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := FlushJournal(t.Context(), journal, spoolConfig(dir, srv.addr)); err == nil {
				t.Fatal("FlushJournal succeeded")
			}
			if got, err := os.ReadFile(other); err != nil || string(got) != "another record" {
				t.Errorf("the other record was written over: %q, %v", got, err)
			}
			if got := contents(t, dir); len(got) != 2 {
				t.Errorf("spool holds %v", journalFiles(t, dir))
			}
		})
	}
}

func TestSpoolDeliveryRefusesAnUnsafeDirectory(t *testing.T) {
	dir := t.TempDir()
	spoolFile(t, dir, "logsh-a.v2.journal", framed(t, eventAccept()))
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	cfg := spoolConfig(dir, unreachableServer)
	if _, err := DeliverSpool(context.Background(), cfg, func(string) {}); err == nil || !strings.Contains(err.Error(), "sticky") {
		t.Fatalf("DeliverSpool = %v, want a refusal", err)
	}
	if got := contents(t, dir); len(got) != 1 || got["logsh-a.v2.journal"] == "" {
		t.Errorf("spool holds %v", journalFiles(t, dir))
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := DeliverSpool(context.Background(), cfg, func(string) {}); err != nil {
		t.Fatalf("a sticky shared spool was refused: %v", err)
	}
	if _, err := DeliverSpool(context.Background(), spoolConfig("", unreachableServer), func(string) {}); err == nil {
		t.Error("no spool configured was accepted")
	}
}
