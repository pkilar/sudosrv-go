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

	"sudosrv/internal/eventlog"
	pb "sudosrv/pkg/sudosrv_proto"
)

// removeTiming makes the chmod that seals a finished session fail, and nothing
// else: the stream and the timing file are written through open descriptors.
func removeTiming(t *testing.T, lh *liveHandler) string {
	t.Helper()
	all := lh.registry.Snapshot()
	if len(all) != 1 {
		t.Fatalf("registry holds %d sessions, want 1", len(all))
	}
	dir := all[0].Provider.LiveStats().SessionDir
	if err := os.Remove(filepath.Join(dir, "timing")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestStoredExitOfAnUnsealedSessionIsLoggedAsStored(t *testing.T) {
	signalled := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{Signal: "KILL"}}}
	tests := map[string]struct {
		exit    *pb.ClientMessage
		logExit bool
		want    []string
		stored  string // in log.json
	}{
		"exit status":  {exit: exitWith(3), logExit: true, want: []string{"accept", "exit", "alert"}, stored: `"exit_value": 3`},
		"signal":       {exit: signalled, logExit: true, want: []string{"accept", "exit", "alert"}, stored: `"signal": "KILL"`},
		"log_exit off": {exit: exitWith(3), want: []string{"accept", "alert"}, stored: `"exit_value": 3`},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.log")
			if err := eventlog.Global.Configure(eventlog.Settings{
				Type: eventlog.TypeLogfile, Format: eventlog.FormatJSON, FilePath: path,
				LogExit: tc.logExit, FileMode: 0o600,
			}); err != nil {
				t.Fatalf("configure event log: %v", err)
			}
			t.Cleanup(func() { _ = eventlog.Global.Close() })
			lh, logID := openSession(t, templatedLocalConfig(t), []byte("output"))
			dir := removeTiming(t, lh)

			lh.send(t, tc.exit)
			// The client is told what it was told before.
			if got := lh.reply(t).GetError(); got != "Internal Server Error" {
				t.Errorf("reply error = %q", got)
			}
			lh.expectReturned(t)

			logJSON, err := os.ReadFile(filepath.Join(dir, "log.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(logJSON), tc.stored) {
				t.Fatalf("log.json lacks %s: %s", tc.stored, logJSON)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			events := decodeEvents(t, strings.Split(string(data), "\n"))
			if got := eventNames(events); !slices.Equal(got, tc.want) {
				t.Fatalf("events = %v, want %v: %+v", got, tc.want, events)
			}
			alert := events[len(events)-1]
			if alert.TSID != logID || alert.Command != "/bin/bash" {
				t.Errorf("alert = %+v, want one of /bin/bash in session %s", alert, logID)
			}
			for _, want := range []string{unsealedRecordPrefix, "stored", "restart", "writable", "read-only"} {
				if !strings.Contains(alert.Reason, want) {
					t.Errorf("reason = %q, want it to hold %q", alert.Reason, want)
				}
			}
			if strings.Contains(alert.Reason, "not stored") {
				t.Errorf("reason = %q says the exit was not stored", alert.Reason)
			}
		})
	}
}

// transcriptMessages are those that add to a session's transcript.
func transcriptMessages() map[string]*pb.ClientMessage {
	buf := &pb.IoBuffer{Delay: &pb.TimeSpec{TvNsec: 1}, Data: []byte("x")}
	return map[string]*pb.ClientMessage{
		"ttyin":   {Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: buf}},
		"ttyout":  {Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: buf}},
		"stdin":   {Type: &pb.ClientMessage_StdinBuf{StdinBuf: buf}},
		"stdout":  {Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: buf}},
		"stderr":  {Type: &pb.ClientMessage_StderrBuf{StderrBuf: buf}},
		"winsize": {Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: buf.Delay, Rows: 2, Cols: 2}}},
		"suspend": {Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: buf.Delay, Signal: "TSTP"}}},
	}
}

func requireIncompleteAlert(t *testing.T, events []jsonEvent, cause string) {
	t.Helper()
	if got := eventNames(events); !slices.Equal(got, []string{"accept", "alert"}) {
		t.Fatalf("events = %v, want the accept and one alert: %+v", got, events)
	}
	alert := events[1]
	if alert.TSID == "" || alert.TSID != events[0].TSID || alert.Command != "/bin/bash" {
		t.Errorf("alert = %+v, want one of /bin/bash in session %s", alert, events[0].TSID)
	}
	if !strings.HasPrefix(alert.Reason, incompleteRecordPrefix) || !strings.Contains(alert.Reason, cause) {
		t.Errorf("reason = %q, want %q and %q", alert.Reason, incompleteRecordPrefix, cause)
	}
}

// However the store fails, and however often, the session gets one alert.
func TestFirstUnstoredIOIsReportedOnce(t *testing.T) {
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
		for name, msg := range transcriptMessages() {
			t.Run(failure+"/"+name, func(t *testing.T) {
				read := eventLogAs(t, eventlog.FormatJSON)
				h, done := newEventTestHandler(t)
				t.Cleanup(done)
				sessionThat(fail.then)(h)
				if _, err := h.handleAccept(acceptAt(100, 0, "/bin/bash", true).GetAcceptMsg()); err != nil {
					t.Fatalf("handleAccept: %v", err)
				}
				process := func(msg *pb.ClientMessage) {
					defer func() { _ = recover() }()
					_, _ = h.processMessage(msg)
				}
				// The mock's first call opens the session.
				process(msg)
				process(msg)
				process(transcriptMessages()["ttyout"])

				requireIncompleteAlert(t, decodeEvents(t, read()), fail.cause)
			})
		}
	}
}

// A sealed exit and stored I/O leave no alert at all.
func TestStoredSessionLeavesNoAlert(t *testing.T) {
	read := eventLogAs(t, eventlog.FormatJSON)
	lh, _ := openSession(t, templatedLocalConfig(t), []byte("output"))
	finish(t, lh, exitWith(0))
	if got := eventNames(decodeEvents(t, read())); !slices.Equal(got, []string{"accept", "exit"}) {
		t.Errorf("events = %v", got)
	}
}

func TestIOThatCannotBeStoredLeavesAnAlert(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		read := eventLogAs(t, eventlog.FormatJSON)
		lh, _ := openSession(t, templatedLocalConfig(t), []byte("output"))
		// A directory where the stream file has to be created.
		dir := lh.registry.Snapshot()[0].Provider.LiveStats().SessionDir
		if err := os.Mkdir(filepath.Join(dir, "ttyin"), 0o700); err != nil {
			t.Fatal(err)
		}
		lh.send(t, transcriptMessages()["ttyin"])
		if got := lh.reply(t); got.GetError() == "" {
			t.Fatalf("reply = %v, want an error", got)
		}
		lh.expectReturned(t)
		requireIncompleteAlert(t, decodeEvents(t, read()), "ttyin")
	})

	t.Run("local resumed session", func(t *testing.T) {
		read := eventLogAs(t, eventlog.FormatJSON)
		cfg := templatedLocalConfig(t)
		logID := interrupt(t, cfg, acceptAt(100, 0, "/bin/bash", true))
		lh := startHandler(t, cfg, nil)
		lh.send(t, restartFrom(logID, 1))
		lh.reply(t)
		dir := lh.registry.Snapshot()[0].Provider.LiveStats().SessionDir
		if err := os.Mkdir(filepath.Join(dir, "ttyin"), 0o700); err != nil {
			t.Fatal(err)
		}
		lh.send(t, transcriptMessages()["ttyin"])
		lh.reply(t)
		lh.expectReturned(t)
		requireIncompleteAlert(t, decodeEvents(t, read()), "ttyin")
	})

	t.Run("relay", func(t *testing.T) {
		// The file size limit is process wide, so it is set in a child.
		const inChild = "SUDOSRV_TEST_FSIZE_UNSTORED_IO"
		if os.Getenv(inChild) == "" {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIOThatCannotBeStoredLeavesAnAlert$/^relay$", "-test.v")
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
		lh, _ := openSession(t, relayConfig(cache, false), bytes.Repeat([]byte("x"), 64<<10))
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
		lh.send(t, transcriptMessages()["ttyout"])
		reply := lh.reply(t)
		lh.expectReturned(t)
		events := decodeEvents(t, read())
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &previous); err != nil {
			t.Fatalf("restoring RLIMIT_FSIZE: %v", err)
		}
		if reply.GetError() == "" {
			t.Fatalf("reply = %v, want an error", reply)
		}
		requireIncompleteAlert(t, events, "file too large")
	})
}
