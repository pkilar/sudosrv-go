// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func eventNames(events []jsonEvent) []string {
	names := make([]string, len(events))
	for i, e := range events {
		names[i] = e.Event
	}
	return names
}

// requireUnstoredAlert checks that the event log holds the session's accept and
// then one alert naming the same session, and no record of the message that was
// not stored.
func requireUnstoredAlert(t *testing.T, events []jsonEvent, command string, inReason ...string) {
	t.Helper()
	if got := eventNames(events); !slices.Equal(got, []string{"accept", "alert"}) {
		t.Fatalf("events = %v, want the accept and one alert: %+v", got, events)
	}
	alert := events[1]
	if alert.TSID == "" || alert.TSID != events[0].TSID || alert.Command != command || alert.ExitValue != "" {
		t.Errorf("alert = %+v, want one of %s in session %s without an exit value", alert, command, events[0].TSID)
	}
	if !strings.HasPrefix(alert.Reason, refusalReasonPrefix) {
		t.Errorf("reason = %q, want it to start %q", alert.Reason, refusalReasonPrefix)
	}
	for _, want := range inReason {
		if !strings.Contains(alert.Reason, want) {
			t.Errorf("reason = %q, want it to hold %q", alert.Reason, want)
		}
	}
}

// openSession starts a real session over a live connection and records some
// output in it.
func openSession(t *testing.T, cfg *config.Config, output []byte) (*liveHandler, string) {
	t.Helper()
	lh := startHandler(t, cfg, nil)
	lh.send(t, acceptAt(100, 0, "/bin/bash", true))
	logID := lh.reply(t).GetLogId()
	if logID == "" {
		t.Fatal("no log_id reply")
	}
	lh.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvNsec: 1}, Data: output,
	}}})
	// The first output of a session is committed at once.
	if got := lh.reply(t); got.GetCommitPoint() == nil {
		t.Fatalf("reply = %v, want a commit_point", got)
	}
	return lh, logID
}

func exitAfterFault(t *testing.T, lh *liveHandler) *pb.ServerMessage {
	t.Helper()
	lh.send(t, exitWith(3))
	return lh.reply(t)
}

func TestExitThatCannotBeStoredIsNotLoggedAsAnExit(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		read := eventLogAs(t, eventlog.FormatJSON)
		lh, logID := openSession(t, templatedLocalConfig(t), []byte("output"))
		all := lh.registry.Snapshot()
		if len(all) != 1 {
			t.Fatalf("registry holds %d sessions, want 1", len(all))
		}
		// A directory where log.json is rewritten makes storing the exit fail.
		tmp := filepath.Join(all[0].Provider.LiveStats().SessionDir, "log.json.tmp")
		if err := os.MkdirAll(filepath.Join(tmp, "keep"), 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}

		if got := exitAfterFault(t, lh); got.GetError() == "" {
			t.Fatalf("reply = %v, want an error", got)
		}
		lh.expectReturned(t)
		events := decodeEvents(t, read())
		requireUnstoredAlert(t, events, "/bin/bash", "exit status 3", "not stored", "log.json")
		if events[1].TSID != logID {
			t.Errorf("alert names session %s, want %s", events[1].TSID, logID)
		}
	})

	t.Run("local event-only", func(t *testing.T) {
		read := eventLogAs(t, eventlog.FormatJSON)
		lh := startHandler(t, templatedLocalConfig(t), nil)
		lh.send(t, acceptAt(100, 0, "/bin/bash", false))
		// A pipe write returns once it is read, so the accept has been stored.
		exit := frames(t, exitWith(3))
		if _, err := lh.conn.Write(exit[:1]); err != nil {
			t.Fatalf("Write: %v", err)
		}
		all := lh.registry.Snapshot()
		if len(all) != 1 {
			t.Fatalf("registry holds %d sessions, want 1", len(all))
		}
		tmp := filepath.Join(all[0].Provider.LiveStats().SessionDir, "log.json.tmp")
		if err := os.MkdirAll(filepath.Join(tmp, "keep"), 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if _, err := lh.conn.Write(exit[1:]); err != nil {
			t.Fatalf("Write: %v", err)
		}

		if got := lh.reply(t); got.GetError() == "" {
			t.Fatalf("reply = %v, want an error", got)
		}
		lh.expectReturned(t)
		requireUnstoredAlert(t, decodeEvents(t, read()), "/bin/bash", "exit status 3 not stored", "log.json")
	})

	t.Run("relay", func(t *testing.T) {
		// The file size limit is process wide, so it is set in a child.
		const inChild = "SUDOSRV_TEST_FSIZE_UNSTORED_EXIT"
		if os.Getenv(inChild) == "" {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()[:strings.Index(t.Name(), "/")]+"$/^relay$", "-test.v")
			cmd.Env = append(os.Environ(), inChild+"=1")
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
				t.Fatalf("child process: %v\n%s", err, out)
			}
			return
		}
		read := eventLogAs(t, eventlog.FormatJSON)
		cache := t.TempDir()
		// Far more output than the event log grows to.
		lh, logID := openSession(t, relayConfig(cache, false), bytes.Repeat([]byte("x"), 64<<10))
		journals, err := filepath.Glob(filepath.Join(cache, "*.log"))
		if err != nil || len(journals) != 1 {
			t.Fatalf("journals = %v, %v", journals, err)
		}
		info, err := os.Stat(journals[0])
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		var previous syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &previous); err != nil {
			t.Fatalf("Getrlimit: %v", err)
		}
		signal.Ignore(syscall.SIGXFSZ)
		t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
		limit := previous
		limit.Cur = uint64(info.Size())
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatalf("Setrlimit: %v", err)
		}
		reply := exitAfterFault(t, lh)
		lh.expectReturned(t)
		events := decodeEvents(t, read())
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &previous); err != nil {
			t.Fatalf("restoring RLIMIT_FSIZE: %v", err)
		}
		if reply.GetError() == "" {
			t.Fatalf("reply = %v, want an error", reply)
		}
		requireUnstoredAlert(t, events, "/bin/bash", "exit status 3", "not stored", "file too large")
		if events[1].TSID != logID {
			t.Errorf("alert names session %s, want %s", events[1].TSID, logID)
		}
	})
}

// sessionThat opens with a log ID and hands every later message to then.
func sessionThat(then func() (*pb.ServerMessage, error)) func(*Handler) {
	return func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			opened := false
			return &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
				if !opened {
					opened = true
					return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "test-id"}}, nil
				}
				return then()
			}}, nil
		}
		h.sessionFactories.newLocalEventSession = h.sessionFactories.newLocalStorageSession
	}
}

// inSessionMessages are those the event log takes a record from, with what the
// alert must say and name when one cannot be stored.
var inSessionMessages = map[string]struct {
	msg     *pb.ClientMessage
	command string
	reason  []string
}{
	"sub-command accept": {msg: acceptAt(101, 0, "/bin/sub", false), command: "/bin/sub"},
	"sub-command reject": {
		msg: rejectAt(101, "/bin/refused"), command: "/bin/refused",
		reason: []string{"sub-command reject (intercepted) not stored"},
	},
	"alert": {msg: inSessionAlert(), command: "/bin/alerted", reason: []string{"alert (tampering) not stored"}},
	"alert naming nothing": {
		msg: &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
			AlertTime: &pb.TimeSpec{TvSec: 1}, Reason: "bare",
		}}},
		command: "/bin/bash", reason: []string{"alert (bare) not stored"},
	},
	"exit": {msg: exitWith(7), command: "/bin/bash", reason: []string{"exit status 7 not stored"}},
	"killed": {
		msg:     &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{Signal: "KILL"}}},
		command: "/bin/bash", reason: []string{"exit by signal KILL not stored"},
	},
}

// However the store fails, the message leaves the alert and no other record.
func TestMessageThatCannotBeStoredLeavesOneAlert(t *testing.T) {
	failures := map[string]struct {
		then  func() (*pb.ServerMessage, error)
		cause string
	}{
		"error": {
			then:  func() (*pb.ServerMessage, error) { return nil, errDiskFull },
			cause: errDiskFull.Error(),
		},
		"error reply": {
			then: func() (*pb.ServerMessage, error) {
				return &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "no room"}}, nil
			},
			cause: "no room",
		},
		"panic": {
			then:  func() (*pb.ServerMessage, error) { panic("store") },
			cause: "the server failed while storing it",
		},
	}
	for failure, fail := range failures {
		for name, tc := range inSessionMessages {
			t.Run(failure+"/"+name, func(t *testing.T) {
				read := eventLogAs(t, eventlog.FormatJSON)
				lh := startHandler(t, templatedLocalConfig(t), sessionThat(fail.then))
				lh.send(t, acceptAt(100, 0, "/bin/bash", true))
				lh.reply(t)
				lh.send(t, tc.msg)
				if failure != "panic" {
					lh.reply(t)
				}
				<-lh.done

				requireUnstoredAlert(t, decodeEvents(t, read()), tc.command, append(tc.reason, fail.cause)...)
			})
		}
	}
}

// The record follows the store: nothing is in the event log while the session
// is still at work, and it is there once the session has answered.
func TestMessageIsLoggedOnlyOnceItIsStored(t *testing.T) {
	for name, tc := range inSessionMessages {
		for session, expectIobufs := range map[string]bool{"I/O session": true, "event-only session": false} {
			t.Run(name+"/"+session, func(t *testing.T) {
				read := eventLogAs(t, eventlog.FormatJSON)
				h, done := newEventTestHandler(t)
				t.Cleanup(done)
				var during []string
				sessionThat(func() (*pb.ServerMessage, error) {
					during = eventNames(decodeEvents(t, read()))
					return nil, nil
				})(h)
				if _, err := h.handleAccept(acceptAt(100, 0, "/bin/bash", expectIobufs).GetAcceptMsg()); err != nil {
					t.Fatalf("handleAccept: %v", err)
				}
				if !expectIobufs {
					// An event-only accept is answered with nothing, so the
					// mock's first call is the message under test.
					if _, err := h.session.HandleClientMessage(nil); err != nil {
						t.Fatalf("opening the mock: %v", err)
					}
				}
				if _, err := h.processMessage(tc.msg); err != nil {
					t.Fatalf("processMessage: %v", err)
				}
				if !slices.Equal(during, []string{"accept"}) {
					t.Errorf("events while storing = %v, want only the accept", during)
				}
				if got := decodeEvents(t, read()); len(got) != 2 || strings.HasPrefix(got[1].Reason, refusalReasonPrefix) {
					t.Errorf("events = %+v, want the accept and the message's own record", got)
				}
			})
		}
	}
}

// With log_exit off there are no exit records, but an exit that was lost is
// still an alert.
func TestUnstoredExitIsRecordedWithLogExitOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.log")
	if err := eventlog.Global.Configure(eventlog.Settings{
		Type: eventlog.TypeLogfile, Format: eventlog.FormatJSON, FilePath: path, FileMode: 0o600,
	}); err != nil {
		t.Fatalf("configure event log: %v", err)
	}
	t.Cleanup(func() { _ = eventlog.Global.Close() })
	lh := startHandler(t, templatedLocalConfig(t), sessionThat(func() (*pb.ServerMessage, error) {
		return nil, errDiskFull
	}))
	lh.send(t, acceptAt(100, 0, "/bin/bash", true))
	lh.reply(t)
	lh.send(t, exitWith(7))
	lh.reply(t)
	lh.expectReturned(t)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	requireUnstoredAlert(t, decodeEvents(t, strings.Split(string(data), "\n")), "/bin/bash", "exit status 7 not stored")
}

// A resumed session whose accept cannot be read says so on its alert, as it
// does on its other records.
func TestUnstoredExitOfAResumedSessionSaysItIsIncomplete(t *testing.T) {
	read := eventLogAs(t, eventlog.FormatJSON)
	lh := startHandler(t, templatedLocalConfig(t), func(h *Handler) {
		h.sessionFactories.newLocalRestartSession = func(*pb.RestartMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
				return nil, errDiskFull
			}}, nil
		}
	})
	lh.send(t, restartOf(missingLogID("alice/000001")))
	lh.reply(t)
	lh.send(t, exitWith(0))
	lh.reply(t)
	lh.expectReturned(t)

	events := decodeEvents(t, read())
	if len(events) != 1 || events[0].Event != "alert" ||
		!strings.Contains(events[0].Reason, "exit status 0 not stored") ||
		!strings.Contains(events[0].Reason, incompleteEventReason) {
		t.Errorf("events = %+v, want one alert marked incomplete", events)
	}
}
