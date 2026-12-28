package logshell

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// spooled is what one journal holds, whatever it was left as.
type spooled struct {
	path     string
	messages []*pb.ClientMessage
}

func readJournal(t *testing.T, dir string) spooled {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("spool = %q (%v), want one journal", files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	s := spooled{path: files[0]}
	for {
		msg, err := logsrvclient.ReadMessage(f)
		if errors.Is(err, io.EOF) {
			return s
		}
		if err != nil {
			t.Fatalf("journal %s: %v", s.path, err)
		}
		s.messages = append(s.messages, msg)
	}
}

// shape names the records in order, as far as these tests care.
func shape(messages []*pb.ClientMessage) string {
	var names []string
	for _, msg := range messages {
		switch msg.Type.(type) {
		case *pb.ClientMessage_AcceptMsg:
			names = append(names, "accept")
		case *pb.ClientMessage_AlertMsg:
			names = append(names, "marker")
		case *pb.ClientMessage_ExitMsg:
			names = append(names, "exit")
		default:
			names = append(names, "data")
		}
	}
	return strings.Join(names, " ")
}

// gapFault says which of the records around a gap cannot be written.
type gapFault struct {
	markerFailures int // how many times the marker is refused
	exit           bool
}

func (f *gapFault) refuse(msg *pb.ClientMessage) bool {
	switch {
	case msg.GetAlertMsg() != nil:
		f.markerFailures--
		return f.markerFailures >= 0
	case msg.GetExitMsg() != nil:
		return f.exit
	}
	return true
}

type faultyJournal struct {
	*journalSink
	fault gapFault
}

func (s *faultyJournal) Send(msg *pb.ClientMessage) error {
	if s.fault.refuse(msg) {
		return errDiskFull
	}
	return s.journalSink.Send(msg)
}

// fakeStream is a connection to a log server, which has no intact method.
type fakeStream struct {
	Sink
	fault    gapFault
	got      []*pb.ClientMessage
	finished bool
}

func (s *fakeStream) Start(_ context.Context, accept *pb.ClientMessage) (string, error) {
	s.got = append(s.got, accept)
	return "", nil
}

func (s *fakeStream) Send(msg *pb.ClientMessage) error {
	if s.fault.refuse(msg) {
		return errDiskFull
	}
	s.got = append(s.got, msg)
	return nil
}

func (s *fakeStream) Finish(context.Context, time.Duration) error {
	s.finished = true
	return nil
}

func (s *fakeStream) Close() error { return nil }

func testAccept(expectIO bool) *pb.ClientMessage {
	meta := CollectMeta("/dev/pts/9", WinSize{}, "/bin/sh", []string{"sh"})
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: timeSpec(time.Now()), InfoMsgs: meta.InfoMessages(), ExpectIobufs: expectIO,
	}}}
}

// startOn begins a record on sink, which is wrapped as a session's is.
func startOn(t *testing.T, sink Sink, cfg *Config, expectIO bool) *Recorder {
	t.Helper()
	buffered := newBufferedSink(sink)
	t.Cleanup(func() { _ = buffered.Close() })
	accept := testAccept(expectIO)
	logID, err := buffered.Start(t.Context(), accept)
	if err != nil {
		t.Fatal(err)
	}
	return newRecorder(buffered, cfg, time.Now(), logID, accept)
}

var gapCases = map[string]struct {
	fault gapFault
	// records is what follows the accept; delivered that the journal of an I/O
	// session, and of an event-only one, may go to the server.
	records                  string
	deliverIO, deliverEvents bool
}{
	"both fit":                {gapFault{}, "marker exit", true, true},
	"marker fits on retry":    {gapFault{markerFailures: 1}, "marker exit", true, true},
	"only the exit would fit": {gapFault{markerFailures: 100}, "", false, false},
	"only the marker fits":    {gapFault{exit: true}, "marker", false, true},
	"neither fits":            {gapFault{markerFailures: 100, exit: true}, "", false, false},
}

// A journal with a gap goes to the server only with the gap marked ahead of
// the exit. Otherwise it has no exit, and is set aside under a name nothing
// delivers.
func TestJournalWithAGapIsMarkedOrSetAside(t *testing.T) {
	for name, tc := range gapCases {
		for _, failClosed := range []bool{true, false} {
			for _, expectIO := range []bool{true, false} {
				t.Run(name+map[bool]string{true: "/closed", false: "/open"}[failClosed]+map[bool]string{true: "/io", false: "/events"}[expectIO], func(t *testing.T) {
					quicken(t)
					alerts := captureAlerts(t, nil)
					cfg := spooledConfig(t)
					cfg.FailClosed = failClosed
					journal, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
					if err != nil {
						t.Fatal(err)
					}
					rec := startOn(t, &faultyJournal{journalSink: journal, fault: tc.fault}, cfg, expectIO)

					// An event-only session has no data to lose: its first
					// failure is the exit's, or an alert's.
					if expectIO {
						rec.check(rec.Stream("stdout", []byte("lost")))
					} else {
						rec.check(rec.sink.Send(&pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{}}}))
					}
					outcome, err := rec.conclude(Outcome{}, rec.Exit(t.Context(), 0, "", false))

					if !errors.Is(err, errDiskFull) {
						t.Errorf("err = %v, want the failure", err)
					}
					if (outcome.ExitCode != 0) != failClosed {
						t.Errorf("exit code = %d", outcome.ExitCode)
					}
					j := readJournal(t, cfg.Server.JournalDirectory)
					if got, want := shape(j.messages), strings.TrimSpace("accept "+tc.records); got != want {
						t.Errorf("journal holds %q, want %q", got, want)
					}
					deliver := tc.deliverIO
					if !expectIO {
						deliver = tc.deliverEvents
					}
					wantSuffix := JournalSuffix + journalIncomplete
					if deliver {
						// The server is unreachable, so delivery was tried.
						wantSuffix = JournalSuffix + journalUndelivered
					}
					if !strings.HasSuffix(j.path, wantSuffix) {
						t.Errorf("journal left as %s, want %s", j.path, wantSuffix)
					}
					if got := errors.Is(err, ErrJournalIncomplete); got == deliver {
						t.Errorf("errors.Is(ErrJournalIncomplete) = %v: %v", got, err)
					}
					if !deliver && !strings.Contains(strings.Join(alerts.all(), "\n"), j.path) {
						t.Errorf("alerts = %q, want one saying where the journal is", alerts.all())
					}
					if len(alerts.all()) == 0 {
						t.Error("no alert")
					}
				})
			}
		}
	}
}

// A stream has the marker held until it can be sent, and is sent no exit
// without it.
func TestStreamIsSentNoExitAheadOfTheGapMarker(t *testing.T) {
	for name, tc := range gapCases {
		t.Run(name, func(t *testing.T) {
			captureAlerts(t, nil)
			stream := &fakeStream{fault: tc.fault}
			rec := startOn(t, stream, DefaultConfig(), true)
			rec.check(rec.Stream("stdout", []byte("lost")))
			if err := rec.Exit(t.Context(), 0, "", false); !errors.Is(err, errDiskFull) {
				t.Errorf("Exit = %v, want the failure", err)
			}
			if got, want := shape(stream.got), strings.TrimSpace("accept "+tc.records); got != want {
				t.Errorf("sent %q, want %q", got, want)
			}
			if stream.finished {
				t.Error("waited for a commit point on a stream that failed")
			}
		})
	}
}

// Real write failures: the spool has room for some of the closing records, or
// none of them. The soft limit is lowered after the session has started, in a
// process of its own (see filesize_test.go).
func TestSpoolFillingDuringASessionCannotHideTheGap(t *testing.T) {
	exit := 4 + proto.Size(&pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
		RunTime: durationSpec(time.Second),
	}}})
	for name, tc := range map[string]struct {
		room    int
		records string
	}{
		"no room":           {0, "accept"},
		"room for the exit": {exit + 20, "accept"},
		"room for both":     {closingRoom, "accept marker exit"},
	} {
		t.Run(name, func(t *testing.T) {
			out, dir, _ := runHelper(t, limitedRun{what: gapCase, limit: tc.room, soft: true, server: unreachableServer})
			if !strings.Contains(out, "exit_efbig=true\n") {
				t.Errorf("helper printed %q, want the write failure from Exit", out)
			}
			j := readJournal(t, dir)
			if got := shape(j.messages); got != tc.records {
				t.Errorf("journal holds %q, want %q", got, tc.records)
			}
			if complete := strings.HasSuffix(j.path, journalUndelivered); complete != strings.HasSuffix(tc.records, "exit") {
				t.Errorf("journal left as %s", j.path)
			}
		})
	}
}

// A journal left with half a record cannot take the marker, or be delivered.
func TestTornJournalIsSetAside(t *testing.T) {
	quicken(t)
	captureAlerts(t, nil)
	cfg := spooledConfig(t)
	journal, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := startOn(t, journal, cfg, true)
	// Writing and truncating both fail on a read-only descriptor.
	_ = journal.file.Close()
	if journal.file, err = os.Open(journal.path); err != nil {
		t.Fatal(err)
	}
	rec.check(rec.Stream("stdout", []byte("lost")))

	if err := rec.Exit(t.Context(), 0, "", false); !errors.Is(err, ErrJournalIncomplete) {
		t.Errorf("Exit = %v", err)
	}
	j := readJournal(t, cfg.Server.JournalDirectory)
	if got := shape(j.messages); got != "accept" || !strings.HasSuffix(j.path, journalIncomplete) {
		t.Errorf("%s holds %q", j.path, got)
	}
}

// The marker has to fit where little else does, and a server has to take it.
func TestGapMarkerIsSmallAndAcceptable(t *testing.T) {
	accept := testAccept(true)
	rec := newRecorder(&fakeStream{}, DefaultConfig(), time.Now(), "", accept)
	cause := &os.PathError{Op: "write", Path: "/var/spool/" + strings.Repeat("p", 500), Err: syscall.EFBIG}
	marker := rec.gapMarker(cause)

	if err := protocol.ValidateClientMessage(marker, protocol.IOSession); err != nil {
		t.Errorf("a server would refuse the marker: %v", err)
	}
	if size := 4 + proto.Size(marker); size > closingRoom/2 || size >= proto.Size(accept) {
		t.Errorf("marker is %d bytes, the accept %d", size, proto.Size(accept))
	}
	alert := marker.GetAlertMsg()
	if len(alert.GetInfoMsgs()) != 4 {
		t.Errorf("marker names the session by %d values, want 4", len(alert.GetInfoMsgs()))
	}
	reason := alert.GetReason()
	if !strings.Contains(reason, "incomplete") || !strings.Contains(reason, syscall.EFBIG.Error()) || strings.Contains(reason, "ppp") {
		t.Errorf("reason = %q", reason)
	}
}

// A journal that may not be on disk says how the session ended and nothing of
// what is missing, so it is not delivered.
func TestJournalThatCannotBeSyncedIsSetAside(t *testing.T) {
	quicken(t)
	alerts := captureAlerts(t, nil)
	cfg := spooledConfig(t)
	journal, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := startOn(t, journal, cfg, true)
	// The null device takes the writes and refuses the sync.
	_ = journal.file.Close()
	if journal.file, err = os.OpenFile(os.DevNull, os.O_WRONLY, 0); err != nil {
		t.Fatal(err)
	}

	outcome, err := rec.conclude(Outcome{}, rec.Exit(t.Context(), 0, "", false))
	if !errors.Is(err, ErrRecordNotDurable) || outcome.ExitCode == 0 {
		t.Errorf("exit code = %d, err = %v", outcome.ExitCode, err)
	}
	if rec.Err() == nil {
		t.Error("not counted as a recording failure")
	}
	held := journal.path + journalIncomplete
	if _, err := os.Stat(held); err != nil {
		t.Errorf("journal not set aside: %v", err)
	}
	if !strings.Contains(strings.Join(alerts.all(), "\n"), held) {
		t.Errorf("alerts = %q, want one saying where the journal is", alerts.all())
	}
}

// A journal that was set aside stays where it is, whoever asks for it to be
// delivered.
func TestSetAsideJournalIsNotDelivered(t *testing.T) {
	quicken(t)
	dir := t.TempDir()
	path := filepath.Join(dir, JournalPrefix+"x"+JournalSuffix+journalIncomplete)
	if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FlushJournal(t.Context(), path, spooledConfig(t)); !errors.Is(err, ErrJournalIncomplete) {
		t.Errorf("FlushJournal = %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "kept" {
		t.Errorf("journal = %q, %v", got, err)
	}
}

// The marker reaches the server in the record it belongs to.
func TestServerStoresTheGapMarker(t *testing.T) {
	quicken(t)
	captureAlerts(t, nil)
	addr, logDir := startSudosrv(t)
	cfg := spooledConfig(t)
	cfg.Server.LogServers = []string{addr}
	cfg.FailClosed = false
	failSinkAfter(t, 1, false)
	_, _, err := runFailing(t, cfg, "pipe", "echo kept; sleep 0.3; echo lost")
	if !errors.Is(err, errDiskFull) {
		t.Fatalf("err = %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(cfg.Server.JournalDirectory, "*")); len(left) != 0 {
		t.Fatalf("not delivered: %q", left)
	}
	// The client can have its final commit point, and drop the journal, before
	// the server has written what came after the last buffer.
	deadline := time.Now().Add(10 * time.Second)
	for storedContaining(t, logDir, "this record is incomplete") == "" {
		if time.Now().After(deadline) {
			t.Fatal("the server stored no marker of the gap")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// storedContaining is the name of a file under dir that holds want.
func storedContaining(t *testing.T, dir, want string) (name string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if strings.Contains(string(data), want) {
			name = filepath.Base(path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return name
}
