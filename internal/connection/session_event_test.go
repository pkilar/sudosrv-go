// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func subCommandInfo(command string) []*pb.InfoMessage {
	return []*pb.InfoMessage{
		strInfo("submituser", "alice"), strInfo("submithost", "web01"),
		strInfo("runuser", "root"), strInfo("command", command),
		listInfo("runargv", command, "--now"),
	}
}

func acceptAt(seconds int64, nanos int32, command string, expectIobufs bool) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: &pb.TimeSpec{TvSec: seconds, TvNsec: nanos}, ExpectIobufs: expectIobufs,
		InfoMsgs: subCommandInfo(command),
	}}}
}

func rejectAt(seconds int64, command string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: seconds}, Reason: "intercepted", InfoMsgs: subCommandInfo(command),
	}}}
}

func inSessionAlert() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 105}, Reason: "tampering", InfoMsgs: subCommandInfo("/bin/alerted"),
	}}}
}

func exitWith(value int32) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
		ExitValue: value, RunTime: &pb.TimeSpec{TvSec: 1},
	}}}
}

var errDiskFull = errors.New("disk full")

// failingStore makes sessions that open normally and then fail every message.
func failingStore(t *testing.T) func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
	return func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
		opened := false
		return &mockSessionHandler{t: t, HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
			if opened {
				return nil, errDiskFull
			}
			opened = true
			return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "test-id"}}, nil
		}}, nil
	}
}

func restartFrom(logID string, seconds int64) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
		LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: seconds},
	}}}
}

// bothModes runs test against local storage and against a relay whose upstream
// is down, which caches the session.
func bothModes(t *testing.T, test func(t *testing.T, cfg *config.Config)) {
	t.Helper()
	t.Run("local", func(t *testing.T) { test(t, templatedLocalConfig(t)) })
	t.Run("relay", func(t *testing.T) { test(t, relayConfig(t.TempDir(), false)) })
}

type jsonEvent struct {
	Event       string `json:"event"`
	TSID        string `json:"tsid"`
	Command     string `json:"command"`
	Reason      string `json:"reason"`
	SubmitUser  string `json:"submituser"`
	ExitValue   string `json:"exit_value"`
	IologOffset *struct {
		Seconds     int64 `json:"seconds"`
		Nanoseconds int64 `json:"nanoseconds"`
	} `json:"iolog_offset"`
}

func decodeEvents(t *testing.T, lines []string) []jsonEvent {
	t.Helper()
	var events []jsonEvent
	for _, line := range lines {
		start := strings.Index(line, "{")
		if start < 0 {
			continue
		}
		var e jsonEvent
		if err := json.Unmarshal([]byte(line[start:]), &e); err != nil {
			t.Fatalf("Unmarshal %q: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

// drainToClose reads whatever the server sends until it closes the connection.
// The pipe is unbuffered, so this has to run while the client is still writing.
func drainToClose(lh *liveHandler) <-chan error {
	closed := make(chan error, 1)
	go func() {
		for {
			if _, err := lh.client.ReadServerMessage(); err != nil {
				closed <- err
				return
			}
		}
	}()
	return closed
}

// finish sends msgs, the last of them an exit, and waits for the server to
// close the connection.
func finish(t *testing.T, lh *liveHandler, msgs ...*pb.ClientMessage) {
	t.Helper()
	closed := drainToClose(lh)
	for _, msg := range msgs {
		lh.send(t, msg)
	}
	if err := <-closed; !errors.Is(err, io.EOF) {
		t.Fatalf("waiting for the server to close: %v", err)
	}
	lh.expectReturned(t)
}

// talk runs a live connection that opens an I/O session with first and sends
// the rest inside it. It returns the session's log ID.
func talk(t *testing.T, cfg *config.Config, first *pb.ClientMessage, rest ...*pb.ClientMessage) string {
	t.Helper()
	lh := startHandler(t, cfg, nil)
	lh.send(t, first)
	logID := lh.reply(t).GetLogId()
	if logID == "" {
		t.Fatal("no log_id reply")
	}
	finish(t, lh, rest...)
	return logID
}

func TestEventsInsideASessionAreLoggedOnce(t *testing.T) {
	bothModes(t, func(t *testing.T, cfg *config.Config) {
		read := eventLogAs(t, eventlog.FormatJSON)
		logID := talk(t, cfg, acceptAt(100, 0, "/bin/bash", true),
			acceptAt(102, 500_000_000, "/bin/sub", false),
			rejectAt(103, "/bin/refused"),
			inSessionAlert(),
			exitWith(7))

		events := decodeEvents(t, read())
		want := []struct {
			kind, command, reason string
			offsetSeconds         int64
		}{
			{"accept", "/bin/bash", "", 0},
			{"accept", "/bin/sub", "", 2},
			{"reject", "/bin/refused", "intercepted", 3},
			{"alert", "/bin/alerted", "tampering", 0},
			{"exit", "/bin/bash", "", 0},
		}
		if len(events) != len(want) {
			t.Fatalf("got %d events, want %d: %+v", len(events), len(want), events)
		}
		for i, w := range want {
			e := events[i]
			if e.Event != w.kind || e.Command != w.command || e.Reason != w.reason || e.TSID != logID {
				t.Errorf("event %d = %+v, want %s of %s with TSID %s", i, e, w.kind, w.command, logID)
			}
			var offset int64
			if e.IologOffset != nil {
				offset = e.IologOffset.Seconds
			}
			if offset != w.offsetSeconds {
				t.Errorf("event %d: iolog_offset = %d s, want %d", i, offset, w.offsetSeconds)
			}
		}
	})
}

func TestSubCommandLineCarriesTheSessionOffset(t *testing.T) {
	tests := []struct {
		name    string
		seconds int64
		nanos   int32
		suffix  string
	}{
		{"whole seconds", 102, 0, "@2"},
		{"hundredths", 102, 250_000_000, "@2.25"},
		{"under a second", 100, 70_000_000, "@0.07"},
		{"below the printed precision", 100, 9_000_000, ""},
		{"same instant", 100, 0, ""},
		{"clock before the session began", 40, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			read := eventLogAs(t, eventlog.FormatSudo)
			logID := talk(t, templatedLocalConfig(t), acceptAt(100, 0, "/bin/bash", true),
				acceptAt(tc.seconds, tc.nanos, "/bin/sub", false), exitWith(0))

			lines := read()
			if len(lines) != 3 {
				t.Fatalf("got %d lines, want 3: %q", len(lines), lines)
			}
			if want := " ; TSID=" + logID + tc.suffix + " ; COMMAND=/bin/sub --now"; !strings.HasSuffix(lines[1], want) {
				t.Errorf("sub-command line = %q, want suffix %q", lines[1], want)
			}
		})
	}
}

// A session without I/O logs has no transcript to point into.
func TestSubCommandOfAnEventOnlySessionHasNoOffset(t *testing.T) {
	read := eventLogAs(t, eventlog.FormatJSON)
	lh := startHandler(t, templatedLocalConfig(t), nil)
	finish(t, lh, acceptAt(100, 0, "/bin/bash", false), rejectAt(130, "/bin/refused"), exitWith(0))

	events := decodeEvents(t, read())
	if len(events) != 3 || events[1].Event != "reject" || events[1].TSID == "" || events[1].IologOffset != nil {
		t.Errorf("events = %+v, want accept, reject without iolog_offset, exit", events)
	}
}

// The store refusing or failing a message must not cost the audit line.
func TestSubCommandIsLoggedEvenIfTheSessionCannotStoreIt(t *testing.T) {
	for _, msg := range []*pb.ClientMessage{acceptAt(101, 0, "/bin/sub", false), rejectAt(101, "/bin/sub"), inSessionAlert()} {
		read := eventLogAs(t, eventlog.FormatJSON)
		h, done := newEventTestHandler(t)
		t.Cleanup(done)
		h.sessionFactories.newLocalStorageSession = failingStore(t)
		if _, err := h.handleAccept(acceptAt(100, 0, "/bin/bash", true).GetAcceptMsg()); err != nil {
			t.Fatalf("handleAccept: %v", err)
		}
		if _, err := h.processMessage(msg); !errors.Is(err, errDiskFull) {
			t.Fatalf("processMessage(%T): err = %v, want %v", msg.Type, err, errDiskFull)
		}
		// An AcceptMessage answered with an error also leaves the alert
		// every refused command gets.
		want := []string{"accept"}
		switch {
		case msg.GetAcceptMsg() != nil:
			want = append(want, "accept", "alert")
		case msg.GetRejectMsg() != nil:
			want = append(want, "reject")
		default:
			want = append(want, "alert")
		}
		var got []string
		events := decodeEvents(t, read())
		for _, e := range events {
			got = append(got, e.Event)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%T: got events %+v, want %v", msg.Type, events, want)
		}
	}
}

// TestInvalidSubCommandIsLoggedOnlyAsRefused pins that the field bounds are
// applied before a message can reach the event log as what it claims to be:
// the one record of it is the refusal's alert.
func TestInvalidSubCommandIsLoggedOnlyAsRefused(t *testing.T) {
	read := eventLogAs(t, eventlog.FormatJSON)
	h, done := newEventTestHandler(t)
	defer done()
	if _, err := h.handleAccept(acceptAt(100, 0, "/bin/bash", true).GetAcceptMsg()); err != nil {
		t.Fatalf("handleAccept: %v", err)
	}
	long := acceptAt(101, 0, "/bin/sub", false)
	long.GetAcceptMsg().InfoMsgs = append(long.GetAcceptMsg().InfoMsgs, strInfo("submituser", strings.Repeat("a", 4096)))
	if _, err := h.processMessage(long); err == nil {
		t.Fatal("over-long submituser accepted")
	}
	events := decodeEvents(t, read())
	if len(events) != 2 || events[0].Event != "accept" || events[1].Event != "alert" ||
		len(events[1].SubmitUser) != protocol.LoginNameMax {
		t.Errorf("got events %+v, want the initial accept and an alert with submituser cut to %d bytes",
			events, protocol.LoginNameMax)
	}
}

// TestExitAfterRestartIsLogged: the accept arrived on an earlier connection and
// the record still names its command.
func TestExitAfterRestartIsLogged(t *testing.T) {
	bothModes(t, func(t *testing.T, cfg *config.Config) {
		first := startHandler(t, cfg, nil)
		first.send(t, acceptAt(100, 0, "/bin/bash", true))
		logID := first.reply(t).GetLogId()
		first.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
			Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("x"),
		}}})
		if err := first.conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		first.expectReturned(t)

		read := eventLogAs(t, eventlog.FormatJSON)
		second := startHandler(t, cfg, nil)
		second.send(t, restartFrom(logID, 1))
		if cfg.Server.Mode == "local" {
			second.reply(t) // log_id
		}
		finish(t, second, acceptAt(103, 0, "/bin/sub", false), exitWith(9))

		events := decodeEvents(t, read())
		if len(events) != 2 {
			t.Fatalf("got events %+v, want a sub-command accept and an exit", events)
		}
		if e := events[0]; e.Event != "accept" || e.Command != "/bin/sub" || e.TSID != logID ||
			e.IologOffset == nil || e.IologOffset.Seconds != 3 {
			t.Errorf("sub-command after restart = %+v, want offset 3s", e)
		}
		if e := events[1]; e.Event != "exit" || e.ExitValue != "9" || e.TSID != logID ||
			e.Command != "/bin/bash" || e.SubmitUser == "" || e.Reason != "" {
			t.Errorf("exit after restart = %+v, want exit_value 9 of /bin/bash with TSID %s", e, logID)
		}
	})
}
