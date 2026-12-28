package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"uuid"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

// assertSessionStopped checks that a session which has failed to store
// something refuses even the exit, and acknowledges nothing.
func assertSessionStopped(t *testing.T, s messageHandler) {
	t.Helper()
	for range 2 {
		resp, err := s.HandleClientMessage(exitClientMsg())
		if !errors.Is(err, errSessionFailed) || resp != nil {
			t.Fatalf("after a storage failure got response %v, error %v; want no response and errSessionFailed", resp, err)
		}
	}
}

func appendAlert(t *testing.T, events *eventSidecar, reason string) {
	t.Helper()
	if err := events.append(eventAlert, map[string]any{"reason": reason}); err != nil {
		t.Fatalf("append: %v", err)
	}
}

// plantDirectory puts a non-empty directory where a session file belongs.
func plantDirectory(t *testing.T, sessionDir, name string) (remove func()) {
	t.Helper()
	path := filepath.Join(sessionDir, name)
	if err := os.MkdirAll(filepath.Join(path, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

// closeFailingFile is a sidecar file whose deferred write fails at close.
type closeFailingFile struct{ sidecarFile }

func (f closeFailingFile) Close() error {
	return errors.Join(f.sidecarFile.Close(), syscall.EDQUOT)
}

func closeUnder(t *testing.T, f *os.File) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// assertIncomplete checks that nothing on disk says the session finished.
func assertIncomplete(t *testing.T, dir string) {
	t.Helper()
	if timingFinalised(statFile(t, dir, fileTiming)) {
		t.Error("timing was made read-only")
	}
	if meta := readLogJSON(t, dir); meta["exit_value"] != nil {
		t.Errorf("log.json records the exit: %v", meta["exit_value"])
	}
}

func TestExitIsNotAcknowledgedUnlessTheSessionIsStored(t *testing.T) {
	faults := map[string]struct {
		compress bool
		want     error
		inject   func(t *testing.T, s *Session) (repair func())
	}{
		"stream file close": {want: os.ErrClosed, inject: func(t *testing.T, s *Session) func() {
			closeUnder(t, s.files["ttyout"])
			return func() {}
		}},
		"unused stream file close": {want: os.ErrClosed, inject: func(t *testing.T, s *Session) func() {
			closeUnder(t, s.files["stderr"])
			return func() {}
		}},
		"timing file close": {want: os.ErrClosed, inject: func(t *testing.T, s *Session) func() {
			closeUnder(t, s.timingFile)
			return func() {}
		}},
		"gzip trailer": {compress: true, want: os.ErrClosed, inject: func(t *testing.T, s *Session) func() {
			closeUnder(t, s.files["ttyout"])
			return func() {}
		}},
		"log.json replace": {want: syscall.EISDIR, inject: func(t *testing.T, s *Session) func() {
			return plantDirectory(t, s.sessionDir, fileLogJSONTmp)
		}},
		"event sidecar close": {want: syscall.EDQUOT, inject: func(t *testing.T, s *Session) func() {
			send(t, s, alertClientMsg("opens the sidecar"))
			s.events.file = closeFailingFile{s.events.file}
			return func() {}
		}},
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			cfg.Compress = fault.compress
			s := startSession(t, cfg, createTestAcceptMessage())
			send(t, s, outputMsg("output"))
			repair := fault.inject(t, s)

			resp, err := s.HandleClientMessage(exitClientMsg())
			if !errors.Is(err, fault.want) || resp != nil {
				t.Fatalf("exit: got response %v, error %v; want no response and %v", resp, err, fault.want)
			}
			assertIncomplete(t, s.sessionDir)
			assertSessionStopped(t, s)
			assertIncomplete(t, s.sessionDir)

			// The failed session holds nothing, so it can be resumed and
			// completed. Compressed sessions cannot be resumed at all.
			repair()
			if fault.compress {
				return
			}
			resumed, err := resumeAt(t, cfg, s.LogID(), &pb.TimeSpec{TvNsec: 1})
			if err != nil {
				t.Fatalf("resume: %v", err)
			}
			defer func() { _ = resumed.Close() }()
			resp, err = resumed.HandleClientMessage(exitClientMsg())
			if err != nil || resp.GetCommitPoint() == nil {
				t.Fatalf("exit after resume: response %v, error %v", resp, err)
			}
			if !timingFinalised(statFile(t, s.sessionDir, fileTiming)) {
				t.Error("completed session left timing writable")
			}
		})
	}
}

// By the time timing is made read-only everything, the exit included, is on
// disk; a failure there still has to reach the client.
func TestExitIsNotAcknowledgedWhenTimingCannotBeMadeReadOnly(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("output"))

	// A symlink leading out of the session directory cannot be chmodded
	// through its root; the open timing handle is unaffected.
	timing := filepath.Join(s.sessionDir, fileTiming)
	moved := filepath.Join(s.sessionDir, "timing.moved")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(timing, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, timing); err != nil {
		t.Fatal(err)
	}

	resp, err := s.HandleClientMessage(exitClientMsg())
	if err == nil || resp != nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("got response %v, error %v; want the chmod failure", resp, err)
	}
	assertSessionStopped(t, s)
	for _, path := range []string{moved, outside} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if timingFinalised(info) {
			t.Errorf("%s was made read-only", path)
		}
	}
}

func TestMessageThatCannotBeStoredStopsTheSession(t *testing.T) {
	winsize := &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{
		Delay: &pb.TimeSpec{TvNsec: 1}, Rows: 24, Cols: 80,
	}}}
	suspend := &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{
		Delay: &pb.TimeSpec{TvNsec: 1}, Signal: "TSTP",
	}}}
	closeTiming := func(t *testing.T, s *Session) { closeUnder(t, s.timingFile) }
	blockSidecar := func(t *testing.T, s *Session) { plantDirectory(t, s.sessionDir, fileEvents) }

	cases := map[string]struct {
		msg    *pb.ClientMessage
		inject func(t *testing.T, s *Session)
	}{
		"output, stream write": {outputMsg("lost"), func(t *testing.T, s *Session) { closeUnder(t, s.files["ttyout"]) }},
		"output, timing write": {outputMsg("lost"), closeTiming},
		"input, stream create": {ttyinMsg("lost"), func(t *testing.T, s *Session) { plantDirectory(t, s.sessionDir, "ttyin") }},
		"window size":          {winsize, closeTiming},
		"suspend":              {suspend, closeTiming},
		"alert":                {alertClientMsg("r"), blockSidecar},
		"sub-command accept":   {subAcceptMsg(strInfoMsg("command", "/bin/ls")), blockSidecar},
		"sub-command reject":   {subRejectMsg("no", strInfoMsg("command", "/bin/rm")), blockSidecar},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			tc.inject(t, s)

			resp, err := s.HandleClientMessage(tc.msg)
			if err == nil || resp != nil {
				t.Fatalf("got response %v, error %v; want no response and an error", resp, err)
			}
			// Later messages fail even though their own files are fine.
			for _, later := range []*pb.ClientMessage{outputMsg("x"), ttyinMsg("x"), winsize, alertClientMsg("x")} {
				resp, err := s.HandleClientMessage(later)
				if !errors.Is(err, errSessionFailed) || resp != nil {
					t.Fatalf("later %T: got response %v, error %v", later.Type, resp, err)
				}
			}
			assertSessionStopped(t, s)
			assertIncomplete(t, s.sessionDir)
		})
	}
}

func TestAcceptIsNotAcknowledgedUnlessTheSessionIsCreated(t *testing.T) {
	for _, name := range []string{fileUUID, fileLog, fileTiming, fileLogJSON, fileLogJSONTmp, fileEvents, "ttyout", "stderr"} {
		t.Run(name, func(t *testing.T) {
			cfg, sessionDir := fixedPathConfig(t)
			plantDirectory(t, sessionDir, name)
			accept := createTestAcceptMessage()

			s, err := NewSession(uuid.NewV4(), accept, cfg)
			if err != nil {
				return // refused before there is a session to acknowledge
			}
			defer func() { _ = s.Close() }()
			resp, err := s.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
			if err == nil || resp != nil {
				t.Fatalf("got response %v, error %v; want no log_id", resp, err)
			}
			assertSessionStopped(t, s)
		})
	}
}

func TestEventOnlyAcceptIsNotAcknowledgedUnlessStored(t *testing.T) {
	for _, name := range []string{fileUUID, fileLogJSON, fileLogJSONTmp, fileEvents} {
		t.Run(name, func(t *testing.T) {
			cfg, sessionDir := fixedPathConfig(t)
			plantDirectory(t, sessionDir, name)
			accept := createTestAcceptMessage()
			accept.ExpectIobufs = false

			s, err := NewEventSession(uuid.NewV4(), accept, cfg)
			if err == nil {
				_ = s.Close()
				t.Fatal("NewEventSession succeeded")
			}
		})
	}
}

func TestEventOnlyExitThatCannotBeStoredFails(t *testing.T) {
	s := startEventSession(t, eventTestConfig(t))
	remove := plantDirectory(t, s.sessionDir, fileLogJSONTmp)

	resp, err := s.HandleClientMessage(exitClientMsg())
	if !errors.Is(err, syscall.EISDIR) || resp != nil {
		t.Fatalf("got response %v, error %v; want no response and EISDIR", resp, err)
	}
	remove()
	assertSessionStopped(t, s)
	if meta := readLogJSON(t, s.sessionDir); meta["exit_value"] != nil {
		t.Errorf("log.json records the exit: %v", meta)
	}
}

func TestCloseReportsEveryFailure(t *testing.T) {
	t.Run("I/O session", func(t *testing.T) {
		s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
		send(t, s, alertClientMsg("opens the sidecar"))
		s.events.file = closeFailingFile{s.events.file}
		closeUnder(t, s.files["ttyout"])
		closeUnder(t, s.timingFile)

		err := s.Close()
		if !errors.Is(err, syscall.EDQUOT) || !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("Close: %v", err)
		}
		for _, want := range []string{"stream file ttyout", "timing file", "event sidecar"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Close did not report the %s: %v", want, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
	t.Run("event-only session", func(t *testing.T) {
		s := startEventSession(t, eventTestConfig(t))
		send(t, s, alertClientMsg("opens the sidecar"))
		s.events.file = closeFailingFile{s.events.file}
		if err := s.Close(); !errors.Is(err, syscall.EDQUOT) {
			t.Fatalf("Close: %v", err)
		}
	})
}

func TestNothingIsAcknowledgedAfterTheExit(t *testing.T) {
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	send(t, s, outputMsg("output"))
	send(t, s, exitClientMsg())
	stored := sessionState(t, s.sessionDir)

	for _, late := range []*pb.ClientMessage{
		exitClientMsg(), outputMsg("late"), ttyinMsg("late"), alertClientMsg("late"),
	} {
		t.Run(fmt.Sprintf("%T", late.Type), func(t *testing.T) {
			resp, err := s.HandleClientMessage(late)
			if err == nil || resp != nil {
				t.Fatalf("got response %v, error %v; want a refusal", resp, err)
			}
		})
	}
	assertStateUnchanged(t, s.sessionDir, stored)
}

func TestConcurrentMessagesOfAFailedSessionAreAllRefused(t *testing.T) {
	sessions := map[string]func(t *testing.T) (messageHandler, string){
		"I/O session": func(t *testing.T) (messageHandler, string) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			return s, s.sessionDir
		},
		"event-only session": func(t *testing.T) (messageHandler, string) {
			s := startEventSession(t, eventTestConfig(t))
			return s, s.sessionDir
		},
	}
	for name, start := range sessions {
		t.Run(name, func(t *testing.T) {
			s, dir := start(t)
			remove := plantDirectory(t, dir, fileEvents)
			if _, err := s.HandleClientMessage(alertClientMsg("first")); err == nil {
				t.Fatal("alert stored into a directory")
			}
			remove()

			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					resp, err := s.HandleClientMessage(alertClientMsg("r"))
					if !errors.Is(err, errSessionFailed) || resp != nil {
						t.Errorf("got response %v, error %v", resp, err)
					}
				})
			}
			wg.Wait()
		})
	}
}

// A rejected message is not a storage failure: nothing of it was to be stored.
func TestInvalidMessageDoesNotStopTheSession(t *testing.T) {
	s := startSession(t, &config.LocalStorageConfig{LogDirectory: t.TempDir(), IologMode: 0o600}, createTestAcceptMessage())
	bad := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: -1}, Data: []byte("x"),
	}}}
	if _, err := s.HandleClientMessage(bad); err == nil {
		t.Fatal("negative delay accepted")
	}
	resp, err := s.HandleClientMessage(exitClientMsg())
	if err != nil || resp.GetCommitPoint() == nil {
		t.Fatalf("exit: response %v, error %v", resp, err)
	}
}
