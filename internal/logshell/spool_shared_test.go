package logshell

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// A spool is written by every account that is recorded, and a delivery runs as
// root. These tests are a hostile writer's moves and the journals next to them
// that still have to get through.

func ttyoutMsg(data []byte) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: data}}}
}

func appendTo(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Error(err)
		return
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		t.Error(err)
	}
}

// deliverWithin runs a delivery that must be over in limit, which is far less
// than the server timeouts the callers configure.
func deliverWithin(t *testing.T, ctx context.Context, cfg *Config, limit time.Duration) (SpoolResult, string, error) {
	t.Helper()
	type outcome struct {
		res    SpoolResult
		report string
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		var lines []string
		res, err := DeliverSpool(ctx, cfg, func(l string) { lines = append(lines, l) })
		done <- outcome{res, strings.Join(lines, "\n"), err}
	}()
	select {
	case out := <-done:
		return out.res, out.report, out.err
	case <-time.After(limit):
		t.Fatalf("delivery is still running after %v", limit)
		return SpoolResult{}, "", nil
	}
}

// ioTakesAllBut has the connection numbered n behave as odd and every other as
// ioTakes.
func ioTakesAllBut(odd int, script func(int, *scriptedServer, protocol.Processor, net.Conn)) func(int, *scriptedServer, protocol.Processor, net.Conn) {
	return func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
		if n == odd {
			script(n, s, p, c)
			return
		}
		ioTakes(n, s, p, c)
	}
}

func TestSpoolDeliveryPutsBackAJournalThatChangedBeforeItWasSent(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, path string){
		"grew": func(t *testing.T, path string) { appendTo(t, path, framed(t, ttyoutMsg([]byte("more")))) },
		"shrank": func(t *testing.T, path string) {
			if err := os.Truncate(path, int64(len(framed(t, ioAccept())))); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			journal := filepath.Join(dir, "logsh-a.v2.journal.undelivered")
			srv := newHookedServer(t, func(n int, _ *scriptedServer) {
				if n == 0 {
					change(t, journal+journalFlushing)
				}
			}, ioTakes)
			spoolFile(t, dir, "logsh-a.v2.journal.undelivered", framed(t, ioAccept(), ttyoutMsg([]byte("x")), exitMsg()))
			spoolFile(t, dir, "logsh-b.v2.journal.undelivered", framed(t, ioAccept(), exitMsg()))
			cfg := spoolConfig(dir, srv.addr)

			res, report := deliverNow(t, cfg)
			if res != (SpoolResult{Delivered: 1, Failed: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			if got := srv.received(0); len(got) != 0 {
				t.Errorf("records of the changed journal were sent: %v", got)
			}
			if !strings.Contains(report, "changed while it was being delivered") {
				t.Errorf("the change was not reported: %s", report)
			}
			if got := journalFiles(t, dir); len(got) != 1 || filepath.Base(got[0]) != filepath.Base(journal) {
				t.Errorf("spool holds %v, want the changed journal under its own name", got)
			}
		})
	}
}

// What a delivery sends is what was there when it claimed the journal, and a
// journal that grew while it was sent is not removed: the rest is nowhere else.
func TestSpoolDeliverySendsOnlyWhatItClaimed(t *testing.T) {
	dir := t.TempDir()
	msgs := []*pb.ClientMessage{ioAccept()}
	for range 128 {
		msgs = append(msgs, ttyoutMsg(bytes.Repeat([]byte("x"), 64<<10)))
	}
	msgs = append(msgs, exitMsg())
	data := framed(t, msgs...)
	extra := framed(t, ttyoutMsg([]byte("appended later")))
	journal := filepath.Join(dir, "logsh-a.v2.journal.undelivered")

	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, c net.Conn) {
		if _, err := s.read(n, p); err != nil {
			return
		}
		// The journal is far bigger than the socket buffers, so the client is
		// still in the middle of it.
		appendTo(t, journal+journalFlushing, extra)
		if err := p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}); err != nil {
			return
		}
		for {
			msg, err := s.read(n, p)
			if err != nil {
				return
			}
			if msg.GetExitMsg() != nil {
				_ = p.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
					CommitPoint: &pb.TimeSpec{TvSec: 1000}}})
			}
		}
	})
	spoolFile(t, dir, filepath.Base(journal), data)

	res, report := deliverNow(t, spoolConfig(dir, srv.addr))
	if res != (SpoolResult{Failed: 1}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
	if got := srv.received(0); len(got) != len(msgs) {
		t.Errorf("server received %d records, want the %d claimed", len(got), len(msgs))
	}
	kept := contents(t, dir)
	if len(kept) != 1 || kept["logsh-a.v2.journal"+journalIndeterminate] != string(data)+string(extra) {
		t.Errorf("spool holds %v, want the whole journal kept as indeterminate", journalFiles(t, dir))
	}
}

// A writer that never stops appending holds up neither its own delivery nor
// anybody else's.
func TestSpoolDeliveryIsNotHeldByAGrowingJournal(t *testing.T) {
	dir := t.TempDir()
	record := framed(t, ttyoutMsg(bytes.Repeat([]byte("x"), 1<<10)))
	evil := spoolFile(t, dir, "logsh-0000.v2.journal",
		slices.Concat(framed(t, ioAccept()), bytes.Repeat(record, 2000)))
	spoolFile(t, dir, "logsh-ffff.v2.journal", framed(t, ioAccept(), exitMsg()))

	f, err := os.OpenFile(evil, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer f.Close()
		tick := time.NewTicker(100 * time.Microsecond)
		defer tick.Stop()
		for range 4000 { // at most 4 MB more
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			if _, err := f.Write(record); err != nil {
				return
			}
		}
	}()
	defer func() { close(stop); <-stopped }()

	cfg := spoolConfig(dir, newScriptedServer(t, ioTakes).addr)
	cfg.Server.ResponseTimeout = time.Minute
	cfg.Server.DeliveryJournalTimeout = 2 * time.Second
	res, report, err := deliverWithin(t, t.Context(), cfg, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Delivered < 1 || !strings.Contains(report, "delivered logsh-ffff.v2.journal") {
		t.Fatalf("the other journal did not get through: %+v: %s", res, report)
	}
	if _, err := os.Stat(filepath.Join(dir, "logsh-ffff.v2.journal")); err == nil {
		t.Error("the other journal is still there")
	}
}

// sessionWithOutput is an I/O journal that only a commit point for its full
// second acknowledges.
func sessionWithOutput(t *testing.T) []byte {
	t.Helper()
	return framed(t, ioAccept(), ttyoutMsg([]byte("x")), exitMsg())
}

func commits(seconds int64) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{TvSec: seconds}}}
}

func TestSpoolDeliveryGivesEachJournalItsTimeBudget(t *testing.T) {
	for name, slow := range map[string]func(int, *scriptedServer, protocol.Processor, net.Conn){
		"never acknowledges": func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) },
		// Each commit point is in time for the response timeout, and none is
		// the last.
		"trickles commit points": func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
			for {
				select {
				case <-s.release:
					return
				case <-time.After(20 * time.Millisecond):
					if p.WriteServerMessage(commits(0)) != nil {
						return
					}
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := sessionWithOutput(t)
			spoolFile(t, dir, "logsh-a.v2.journal.undelivered", data)
			spoolFile(t, dir, "logsh-b.v2.journal.undelivered", framed(t, ioAccept(), exitMsg()))
			cfg := spoolConfig(dir, newScriptedServer(t, ioTakesAllBut(0, slow)).addr)
			cfg.Server.ResponseTimeout = time.Minute
			cfg.Server.DeliveryJournalTimeout = 500 * time.Millisecond

			res, report, err := deliverWithin(t, t.Context(), cfg, 10*time.Second)
			if err != nil || res != (SpoolResult{Delivered: 1, Failed: 1}) {
				t.Fatalf("DeliverSpool = %+v, %v: %s", res, err, report)
			}
			got := contents(t, dir)
			if len(got) != 1 || got["logsh-a.v2.journal"+journalIndeterminate] != string(data) {
				t.Errorf("spool holds %v, want the cut-off journal kept as indeterminate", journalFiles(t, dir))
			}
		})
	}

	t.Run("cut off before anything was sent", func(t *testing.T) {
		dir := t.TempDir()
		data := sessionWithOutput(t)
		spoolFile(t, dir, "logsh-a.v2.journal.undelivered", data)
		srv := newHookedServer(t, func(_ int, s *scriptedServer) { <-s.release }, ioTakes)
		cfg := spoolConfig(dir, srv.addr)
		cfg.Server.ResponseTimeout = time.Minute
		cfg.Server.DeliveryJournalTimeout = 300 * time.Millisecond

		res, report, err := deliverWithin(t, t.Context(), cfg, 10*time.Second)
		if err != nil || res != (SpoolResult{Failed: 1}) {
			t.Fatalf("DeliverSpool = %+v, %v: %s", res, err, report)
		}
		if got := contents(t, dir); len(got) != 1 || got["logsh-a.v2.journal.undelivered"] != string(data) {
			t.Errorf("spool holds %v, want the journal put back", journalFiles(t, dir))
		}
	})
}

// Ending the context, which is what SIGTERM and SIGINT do, interrupts the
// delivery in progress and starts no other.
func TestSpoolDeliveryStopsWhenToldTo(t *testing.T) {
	for name, tc := range map[string]struct {
		beforeHello bool
		want        string // the first journal's name afterwards
	}{
		"before anything is sent":  {true, "logsh-a.v2.journal.undelivered"},
		"waiting for the last ack": {false, "logsh-a.v2.journal" + journalIndeterminate},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := sessionWithOutput(t)
			spoolFile(t, dir, "logsh-a.v2.journal.undelivered", data)
			spoolFile(t, dir, "logsh-b.v2.journal.undelivered", data)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var hello func(int, *scriptedServer)
			if tc.beforeHello {
				hello = func(_ int, s *scriptedServer) { cancel(); <-s.release }
			}
			srv := newHookedServer(t, hello, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
				for {
					msg, err := s.read(n, p)
					if err != nil {
						return
					}
					if msg.GetExitMsg() != nil {
						cancel()
					}
				}
			})
			cfg := spoolConfig(dir, srv.addr)
			cfg.Server.ResponseTimeout = time.Minute

			res, report, err := deliverWithin(t, ctx, cfg, 10*time.Second)
			if !errors.Is(err, context.Canceled) || res != (SpoolResult{Failed: 1}) {
				t.Fatalf("DeliverSpool = %+v, %v: %s", res, err, report)
			}
			got := contents(t, dir)
			if len(got) != 2 || got[tc.want] != string(data) || got["logsh-b.v2.journal.undelivered"] != string(data) {
				t.Errorf("spool holds %v, want %s and the untouched second journal", journalFiles(t, dir), tc.want)
			}
		})
	}
}

// An event-only session is not acknowledged: the wait is for the server to
// close, which has patience of its own.
func TestSpoolDeliveryBoundsTheWaitForAServerToClose(t *testing.T) {
	for name, tc := range map[string]struct {
		cancel bool
		want   error
	}{
		"by the time budget": {false, nil},
		"by being told to":   {true, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := framed(t, eventAccept(), exitMsg())
			spoolFile(t, dir, "logsh-a.v2.journal", data)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) {
				s.drain(n, p)
				if tc.cancel {
					cancel()
				}
				<-s.release
			})
			cfg := spoolConfig(dir, srv.addr)
			cfg.Server.ResponseTimeout = time.Minute
			if !tc.cancel {
				cfg.Server.DeliveryJournalTimeout = 500 * time.Millisecond
			}

			res, report, err := deliverWithin(t, ctx, cfg, 10*time.Second)
			if !errors.Is(err, tc.want) || res != (SpoolResult{Failed: 1}) {
				t.Fatalf("DeliverSpool = %+v, %v: %s", res, err, report)
			}
			if got := contents(t, dir); len(got) != 1 || got["logsh-a.v2.journal"+journalIndeterminate] != string(data) {
				t.Errorf("spool holds %v", journalFiles(t, dir))
			}
		})
	}
}

func TestSpoolDeliveryStartsNothingOnceTheRunHasTakenItsTime(t *testing.T) {
	dir := t.TempDir()
	data := sessionWithOutput(t)
	spoolFile(t, dir, "logsh-a.v2.journal.undelivered", data)
	spoolFile(t, dir, "logsh-b.v2.journal.undelivered", data)
	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) })
	cfg := spoolConfig(dir, srv.addr)
	cfg.Server.ResponseTimeout = time.Minute
	cfg.Server.DeliveryJournalTimeout = 600 * time.Millisecond
	cfg.Server.DeliveryRunTimeout = 200 * time.Millisecond

	res, report, err := deliverWithin(t, t.Context(), cfg, 10*time.Second)
	if err != nil || res != (SpoolResult{Failed: 1, NotTried: 1}) {
		t.Fatalf("DeliverSpool = %+v, %v: %s", res, err, report)
	}
	if !strings.Contains(report, "not tried, this run has taken its time: logsh-b.v2.journal.undelivered") {
		t.Errorf("the journal left for later was not reported: %s", report)
	}
	if got := contents(t, dir); got["logsh-b.v2.journal.undelivered"] != string(data) {
		t.Errorf("spool holds %v", journalFiles(t, dir))
	}
}

// Names are the writer's to choose, so one account could otherwise put any
// number of slow journals ahead of everybody else's.
func TestSpoolDeliveryTakesOwnersInTurn(t *testing.T) {
	got := inTurn([]spoolEntry{{"a", 7}, {"b", 7}, {"c", 7}, {"d", 8}, {"e", 0}, {"f", 8}})
	var names []string
	for _, e := range got {
		names = append(names, e.name)
	}
	if want := []string{"a", "d", "e", "b", "f", "c"}; !slices.Equal(names, want) {
		t.Errorf("order = %v, want %v", names, want)
	}
}

func submituid(uid int) *pb.InfoMessage { return numInfo("submituid", int64(uid)) }

func acceptNaming(info ...*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{InfoMsgs: info}}}
}

func alertNaming(info ...*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{Reason: "r", InfoMsgs: info}}}
}

// A journal's writer chose every byte of it. One that root does not own says who
// submitted the session only if that is its owner.
func TestSpoolDeliveryRefusesAJournalNamingAnotherSubmitter(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root's journals are taken as they are")
	}
	own, other := os.Getuid(), os.Getuid()+1
	for name, msgs := range map[string][]*pb.ClientMessage{
		"another uid":        {acceptNaming(submituid(other))},
		"root's uid":         {acceptNaming(submituid(0))},
		"no submituid":       {acceptNaming(strInfo("submituser", "root"))},
		"submituid as text":  {acceptNaming(strInfo("submituid", "0"))},
		"own then another":   {acceptNaming(submituid(own), submituid(other))},
		"another then own":   {acceptNaming(submituid(other), submituid(own))},
		"a second accept":    {acceptNaming(submituid(own)), acceptNaming(submituid(other))},
		"a second session":   {acceptNaming(submituid(own)), acceptNaming(submituid(own), strInfo("submituser", "root"))},
		"a reject":           {acceptNaming(submituid(own)), {Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{}}}},
		"an alert naming":    {acceptNaming(submituid(own)), alertNaming(submituid(other))},
		"an I/O session":     {{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{ExpectIobufs: true, InfoMsgs: []*pb.InfoMessage{submituid(other)}}}}, exitMsg()},
		"past a good record": {acceptNaming(submituid(own)), exitMsg(), acceptNaming(submituid(other))},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := framed(t, msgs...)
			spoolFile(t, dir, "logsh-a.v2.journal", data)
			spoolFile(t, dir, "logsh-b.v2.journal", framed(t, eventAccept(), exitMsg()))
			srv := newScriptedServer(t, takes)

			res, report := deliverNow(t, spoolConfig(dir, srv.addr))
			if res != (SpoolResult{Delivered: 1, Failed: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			if got := contents(t, dir); len(got) != 1 || got["logsh-a.v2.journal"] != string(data) {
				t.Errorf("spool holds %v, want the refused journal left as it was", journalFiles(t, dir))
			}
			if !strings.Contains(report, "not delivered: logsh-a.v2.journal: journal is refused") {
				t.Errorf("no reason was given: %s", report)
			}
			// Only the good journal's two records reached the server.
			if got := len(srv.received(0)) + len(srv.received(1)); got != 2 {
				t.Errorf("server received %d records", got)
			}
		})
	}

	t.Run("what logsh writes itself", func(t *testing.T) {
		dir := t.TempDir()
		spoolFile(t, dir, "logsh-a.v2.journal", framed(t,
			acceptNaming(submituid(own), strInfo("runuser", "x")),
			alertNaming(strInfo("submituser", "x")), alertNaming(submituid(own)), exitMsg()))
		res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, takes).addr))
		if res != (SpoolResult{Delivered: 1}) {
			t.Fatalf("result = %+v: %s", res, report)
		}
	})
}

// The journal is checked again as it is sent: its writer can rewrite it in place
// after it was validated, without changing its size.
func TestSpoolDeliveryChecksWhatItSends(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root's journals are taken as they are")
	}
	dir := t.TempDir()
	forged := framed(t, acceptNaming(submituid(os.Getuid()^1)))
	journal := filepath.Join(dir, "logsh-a.v2.journal.undelivered")
	srv := newHookedServer(t, func(int, *scriptedServer) {
		f, err := os.OpenFile(journal+journalFlushing, os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		_, werr := f.WriteAt(forged, 0)
		if err := errors.Join(werr, f.Close()); err != nil {
			t.Error(err)
		}
	}, takes)
	data := framed(t, acceptNaming(submituid(os.Getuid())))
	if len(data) != len(forged) {
		t.Fatalf("the forged record has another size: %d and %d", len(forged), len(data))
	}
	spoolFile(t, dir, filepath.Base(journal), data)

	res, report := deliverNow(t, spoolConfig(dir, srv.addr))
	if res != (SpoolResult{Failed: 1}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
	if got := srv.received(0); len(got) != 0 {
		t.Errorf("sent %v", got)
	}
	if got := contents(t, dir); len(got) != 1 || got["logsh-a.v2.journal"+journalIndeterminate] != string(forged) {
		t.Errorf("spool holds %v", journalFiles(t, dir))
	}
}

// root's own journals name whoever sudo or sshd reported. A file owned by uid 0
// is needed, so an unprivileged run re-executes itself in a user namespace that
// maps the test user to root.
func TestSpoolDeliveryTakesRootsJournalsAsTheyAre(t *testing.T) {
	if os.Getuid() != 0 {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Skipf("user namespaces are unavailable: %v", err)
		}
		if err := cmd.Wait(); err != nil || !strings.Contains(out.String(), "--- PASS") {
			t.Fatalf("in user namespace: %v\n%s", err, out.String())
		}
		return
	}

	dir := t.TempDir()
	spoolFile(t, dir, "logsh-a.v2.journal", framed(t, acceptNaming(submituid(1234)), exitMsg()))
	spoolFile(t, dir, "logsh-b.v2.journal", framed(t, acceptNaming(), exitMsg()))
	res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, takes).addr))
	if res != (SpoolResult{Delivered: 2}) {
		t.Fatalf("result = %+v: %s", res, report)
	}
}

func TestSpoolDeliveryRefusesAJournalWithASecondName(t *testing.T) {
	for name, second := range map[string]func(dir string, t *testing.T) string{
		"another journal name": func(dir string, _ *testing.T) string { return filepath.Join(dir, "logsh-c.v2.journal") },
		"a name outside":       func(_ string, t *testing.T) string { return filepath.Join(t.TempDir(), "elsewhere") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			journal := spoolFile(t, dir, "logsh-a.v2.journal", framed(t, eventAccept()))
			other := second(dir, t)
			if err := os.Link(journal, other); err != nil {
				t.Fatal(err)
			}
			srv := newScriptedServer(t, takes)
			res, report := deliverNow(t, spoolConfig(dir, srv.addr))
			if res.Delivered != 0 || res.Failed == 0 || !strings.Contains(report, "has 2 names") {
				t.Fatalf("result = %+v: %s", res, report)
			}
			for _, path := range []string{journal, other} {
				if _, err := os.Lstat(path); err != nil {
					t.Errorf("%s is gone: %v", path, err)
				}
			}
			if got := srv.received(0); len(got) != 0 {
				t.Errorf("sent %v", got)
			}
		})
	}
}

// Anybody who can write the spool can take the name a delivery would claim a
// journal under. That journal is left and reported; nothing is followed or
// written over, and the others go.
func TestSpoolDeliveryLeavesAJournalWhoseClaimNameIsTaken(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	for name, plant := range map[string]func(path string) error{
		"a file":      func(path string) error { return os.WriteFile(path, []byte("planted"), 0o600) },
		"a symlink":   func(path string) error { return os.Symlink(victim, path) },
		"a directory": func(path string) error { return os.Mkdir(path, 0o700) },
		"a fifo":      func(path string) error { return syscall.Mkfifo(path, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			data := framed(t, eventAccept())
			journal := spoolFile(t, dir, "logsh-a.v2.journal", data)
			spoolFile(t, dir, "logsh-b.v2.journal", framed(t, eventAccept(), exitMsg()))
			if err := plant(journal + journalFlushing); err != nil {
				t.Fatal(err)
			}
			planted, err := os.Lstat(journal + journalFlushing)
			if err != nil {
				t.Fatal(err)
			}

			res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, takes).addr))
			if res != (SpoolResult{Delivered: 1, Failed: 1, Waiting: 1}) {
				t.Fatalf("result = %+v: %s", res, report)
			}
			if !strings.Contains(report, "something else already has the name") {
				t.Errorf("no reason was given: %s", report)
			}
			if got, err := os.ReadFile(journal); err != nil || string(got) != string(data) {
				t.Errorf("the journal changed: %v", err)
			}
			now, err := os.Lstat(journal + journalFlushing)
			if err != nil || !os.SameFile(planted, now) || now.Size() != planted.Size() {
				t.Errorf("what was planted was touched: %v", err)
			}
			if _, err := os.Lstat(victim); err == nil {
				t.Error("the symlink was followed")
			}
		})
	}
}

func TestDeliveryBudgetsAreConfigurable(t *testing.T) {
	load := func(body string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte("record_users: []\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadUnchecked(path)
	}
	cfg, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Server; s.DeliveryJournalTimeout != 10*time.Minute || s.DeliveryRunTimeout != time.Hour {
		t.Errorf("defaults = %v, %v", s.DeliveryJournalTimeout, s.DeliveryRunTimeout)
	}
	cfg, err = load("server: {delivery_journal_timeout: 90s, delivery_run_timeout: 2h}\n")
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Server; s.DeliveryJournalTimeout != 90*time.Second || s.DeliveryRunTimeout != 2*time.Hour {
		t.Errorf("set = %v, %v", s.DeliveryJournalTimeout, s.DeliveryRunTimeout)
	}
	for _, key := range []string{"delivery_journal_timeout", "delivery_run_timeout"} {
		if _, err := load("server: {" + key + ": -1s}\n"); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("negative %s: %v", key, err)
		}
	}
	// A config built without the loader gets the defaults, not no time at all.
	dir := t.TempDir()
	spoolFile(t, dir, "logsh-a.v2.journal", framed(t, ioAccept(), exitMsg()))
	bare := spoolConfig(dir, newScriptedServer(t, ioTakes).addr)
	bare.Server.DeliveryJournalTimeout, bare.Server.DeliveryRunTimeout = 0, 0
	if res, report := deliverNow(t, bare); res != (SpoolResult{Delivered: 1}) {
		t.Errorf("zero budgets: %+v: %s", res, report)
	}
}

// An accept that is never answered costs the session a response timeout, not
// for ever.
func TestStreamedAcceptThatIsNotAnsweredTimesOut(t *testing.T) {
	srv := newScriptedServer(t, func(n int, s *scriptedServer, p protocol.Processor, _ net.Conn) { s.drain(n, p) })
	cc := transportConfig(srv.addr)
	cfgs, err := cc.ClientConfigs()
	if err != nil {
		t.Fatal(err)
	}
	proc, err := logsrvclient.Connect(t.Context(), cfgs[0])
	if err != nil {
		t.Fatal(err)
	}
	sink := &streamSink{proc: proc, cfg: cfgs[0], servers: cfgs}
	done := make(chan error, 1)
	go func() {
		_, err := sink.Start(t.Context(), ioAccept())
		done <- err
	}()
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("still waiting, with a response timeout of %v", cfgs[0].OperationTimeout())
		_ = proc.Close()
		<-done
	}
	if err == nil && !t.Failed() {
		t.Error("an unanswered accept was taken as stored")
	}
	if err := sink.Close(); err != nil && !t.Failed() {
		t.Error(err)
	}
}
