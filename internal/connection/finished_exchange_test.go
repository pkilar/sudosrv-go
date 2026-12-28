// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

// lingerLong keeps a finished connection open for as long as a test needs, so
// that the test does not race the close.
func lingerLong(h *Handler) { h.finishedLinger = 30 * time.Second }

// failPromptly shortens the pipe's deadline, so that a server which neither
// answers nor closes fails the test in seconds.
func failPromptly(t *testing.T, lh *liveHandler) {
	t.Helper()
	if err := lh.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
}

// afterFinished is one of every kind of message that could follow.
func afterFinished() map[string]*pb.ClientMessage {
	return map[string]*pb.ClientMessage{
		"reject":            rejectFor("second"),
		"alert":             alertFor("second"),
		"I/O accept":        acceptFrom("alice", true),
		"event-only accept": acceptFrom("alice", false),
		"restart":           restartOf(missingLogID("")),
		"hello":             {Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "again"}}},
		"exit":              {Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}},
		"I/O buffer":        {Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{Delay: &pb.TimeSpec{}, Data: []byte("x")}}},
	}
}

// TestLoneRejectOrAlertCompletesTheExchange pins C's state machine: once a
// reject or alert that opened no session is stored, any further message gets
// "state machine error", is not processed, and the connection is closed.
func TestLoneRejectOrAlertCompletesTheExchange(t *testing.T) {
	firsts := map[string]*pb.ClientMessage{
		"reject": rejectFor("first"),
		"alert":  alertFor("first"),
	}
	modes := map[string]func(*testing.T) *config.Config{
		"local": templatedLocalConfig,
		"relay": func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), false) },
	}
	for mode, newConfig := range modes {
		for firstName, first := range firsts {
			for nextName, next := range afterFinished() {
				for _, pipelined := range []bool{false, true} {
					name := mode + " " + firstName + " then " + nextName
					if pipelined {
						name += " in one write"
					}
					passed := t.Run(name, func(t *testing.T) {
						events := eventRecordsToFile(t)
						cfg := newConfig(t)
						lh := startHandler(t, cfg, lingerLong)
						failPromptly(t, lh)

						written := make(chan error, 1)
						if pipelined {
							wire := frames(t, first, next)
							go func() {
								_, err := lh.conn.Write(wire)
								written <- err
							}()
						} else {
							lh.send(t, first)
							lh.send(t, next)
						}

						if got := lh.reply(t).GetError(); got != stateMachineErrorText {
							t.Fatalf("reply = %q, want %q", got, stateMachineErrorText)
						}
						lh.expectClosed(t)
						lh.expectReturned(t)
						if pipelined {
							if err := <-written; err != nil && !errors.Is(err, io.ErrClosedPipe) {
								t.Fatalf("Write: %v", err)
							}
						}

						// The first message is on record. A further accept
						// adds the alert every refused command gets, and
						// nothing else adds anything.
						want := 1
						if next.GetAcceptMsg() != nil {
							want = 2
						}
						got := events()
						if len(got) != want {
							t.Errorf("event records = %v, want %d", got, want)
						}
						for _, record := range got {
							if record["event"] == "accept" || record["reason"] == "second" {
								t.Errorf("a message after the end was processed: %v", record)
							}
						}
						if n := lh.registry.Len(); n != 0 {
							t.Errorf("registry holds %d sessions, want 0", n)
						}
						if mode == "local" {
							wantRecords := 0
							if firstName == "reject" {
								wantRecords = 1
							}
							if records := recordReasons(t, cfg.LocalStorage.LogDirectory); len(records) != wantRecords {
								t.Errorf("records on disk = %v, want %d", records, wantRecords)
							}
						}
					})
					if !passed {
						// The others would each wait out the same deadline.
						t.FailNow()
					}
				}
			}
		}
	}
}

// TestManyRejectsStoreOneRecord sends rejects for as long as the connection
// takes them.
func TestManyRejectsStoreOneRecord(t *testing.T) {
	cfg := templatedLocalConfig(t)
	lh := startHandler(t, cfg, lingerLong)
	failPromptly(t, lh)

	lh.send(t, rejectFor("first"))
	lh.send(t, rejectFor("second"))
	if got := lh.reply(t).GetError(); got != stateMachineErrorText {
		t.Fatalf("reply = %q, want %q", got, stateMachineErrorText)
	}
	for range 148 {
		if err := lh.client.WriteClientMessage(rejectFor("more")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("writing after the refusal: err = %v, want %v", err, io.ErrClosedPipe)
		}
	}
	lh.expectReturned(t)
	if got := recordReasons(t, cfg.LocalStorage.LogDirectory); len(got) != 1 {
		t.Errorf("records = %v, want the first only", got)
	}
}

// TestFinishedConnectionIsClosedUnprompted covers a client that sends its
// reject or alert and then neither sends nor closes. It does not get to keep
// the connection, whatever idle_timeout says.
func TestFinishedConnectionIsClosedUnprompted(t *testing.T) {
	for name, msg := range map[string]*pb.ClientMessage{"reject": rejectFor("only"), "alert": alertFor("only")} {
		for _, idle := range []time.Duration{0, time.Hour} {
			t.Run(name+" idle_timeout "+idle.String(), func(t *testing.T) {
				cfg := templatedLocalConfig(t)
				cfg.Server.IdleTimeout = idle
				lh := startHandler(t, cfg, nil)
				failPromptly(t, lh)

				lh.send(t, msg)
				lh.expectClosed(t)
				lh.expectReturned(t)
			})
		}
	}
}

// TestFailedRejectDoesNotFinishCleanly keeps the refusal of an unstored reject
// as it was: it is answered with its own error, not treated as stored.
func TestFailedRejectDoesNotFinishCleanly(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() { _, _ = conn.Close(), peer.Close() })
	h := NewHandler(conn, brokenLocalConfig(t))

	if _, err := h.processMessage(rejectFor("unstorable")); !errors.Is(err, errRejectNotStored) {
		t.Fatalf("err = %v, want %v", err, errRejectNotStored)
	}
	if h.finished {
		t.Error("the exchange is marked complete though nothing was stored")
	}
}

// TestSessionOutlivesSubCommandRejectsAndAlerts is the legitimate neighbour:
// inside a session, rejects and alerts complete nothing.
func TestSessionOutlivesSubCommandRejectsAndAlerts(t *testing.T) {
	for _, expectIobufs := range []bool{true, false} {
		name := "event only"
		if expectIobufs {
			name = "I/O"
		}
		t.Run(name, func(t *testing.T) {
			lh := startHandler(t, templatedLocalConfig(t), func(h *Handler) {
				// Would close the session's connection at once if it applied.
				h.finishedLinger = time.Nanosecond
			})

			lh.send(t, acceptFrom("alice", expectIobufs))
			if expectIobufs && lh.reply(t).GetLogId() == "" {
				t.Fatal("no log_id reply")
			}
			for range 3 {
				lh.send(t, rejectFor("sub-command"))
				lh.send(t, alertFor("in session"))
			}
			lh.send(t, acceptFrom("alice", true))
			if expectIobufs && lh.reply(t).GetLogId() == "" {
				t.Fatal("no reply to the sub-command accept")
			}
			lh.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}})
			if expectIobufs && lh.reply(t).GetCommitPoint() == nil {
				t.Fatal("no final commit_point")
			}
			lh.expectClosed(t)
			lh.expectReturned(t)
		})
	}
}
