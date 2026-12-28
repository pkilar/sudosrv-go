// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
)

// startEventLogServer starts a server whose event log is a file in a temporary
// directory. extra is appended to the configuration.
func startEventLogServer(t *testing.T, extra string) (srv *Server, addr, eventPath string) {
	t.Helper()
	t.Cleanup(func() {
		if err := eventlog.Global.Close(); err != nil {
			t.Errorf("event log close: %v", err)
		}
	})
	dir := t.TempDir()
	eventPath = filepath.Join(dir, "events.log")
	srv, addr, _ = startFromBody(t, fmt.Sprintf("server:\n  listen_address: %q\nlocal_storage:\n  log_directory: %q\n"+
		"eventlog:\n  log_type: logfile\nlogfile:\n  path: %q\n%s",
		fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)), filepath.Join(dir, "io"), eventPath, extra))
	return srv, addr, eventPath
}

func logAccept(command string) {
	eventlog.Global.Log(&eventlog.Event{Type: eventlog.Accept, SubmitUser: "alice", Command: command})
}

// drainDelay keeps a stand-in handler busy after it is cancelled, long enough
// that a shutdown which did not wait for it would have closed the event log.
// Nothing that passes depends on its length.
const drainDelay = 200 * time.Millisecond

// An event recorded while a connection unwinds reaches the event log: the log
// is closed only after the handlers have returned.
func TestShutdown_EventsFromDrainingHandlersAreRecorded(t *testing.T) {
	srv, _, eventPath := startEventLogServer(t, "")
	logs := captureAllLogs(t)
	// Connection handlers are tracked by this WaitGroup and stopped by this
	// context.
	srv.waitGroup.Go(func() {
		<-srv.ctx.Done()
		time.Sleep(drainDelay)
		logAccept("/bin/during-drain")
	})

	srv.gracefulShutdown(30 * time.Second)

	if !fileContains(t, eventPath, "/bin/during-drain") {
		t.Errorf("event logged during the drain is missing from the event log; daemon log:\n%s", logs.String())
	}
}

// Nothing new is taken on once the handlers are told to stop: the listeners and
// the management API are closed by then.
func TestShutdown_StopsAcceptingBeforeCancellingHandlers(t *testing.T) {
	srv, addr, _ := startEventLogServer(t,
		"api:\n  listen_address: \"127.0.0.1:0\"\n  auth_token: \""+testToken+"\"\n")
	apiURL := "http://" + srv.apiServer.Addr().String() + "/api/v1/sessions"
	var protocolOpen, apiOpen bool
	srv.waitGroup.Go(func() {
		<-srv.ctx.Done()
		protocolOpen = dialable(t, addr)
		transport := &http.Transport{DisableKeepAlives: true}
		resp, err := (&http.Client{Transport: transport, Timeout: time.Second}).Get(apiURL)
		if err == nil {
			apiOpen = true
			_ = resp.Body.Close()
		}
	})

	srv.gracefulShutdown(30 * time.Second)

	if protocolOpen {
		t.Error("protocol listener still accepting when the handlers were cancelled")
	}
	if apiOpen {
		t.Error("management API still serving when the handlers were cancelled")
	}
}

// A handler that outlives the shutdown timeout does not stop the server from
// closing the event log. What it records before that reaches the file; what it
// records afterwards is reported, with the record, in the daemon's own log.
func TestShutdown_TimeoutClosesEventLogAndReportsLateEvents(t *testing.T) {
	srv, _, eventPath := startEventLogServer(t, "")
	logs := captureAllLogs(t)
	release := make(chan struct{})
	finished := make(chan struct{})
	srv.waitGroup.Go(func() {
		defer close(finished)
		<-srv.ctx.Done()
		logAccept("/bin/before-timeout")
		<-release // ignores the cancellation
		logAccept("/bin/after-close")
	})

	srv.gracefulShutdown(drainDelay)
	close(release)
	<-finished

	output := logs.String()
	if !strings.Contains(output, "Shutdown timeout exceeded") {
		t.Fatalf("shutdown did not time out:\n%s", output)
	}
	if !fileContains(t, eventPath, "/bin/before-timeout") {
		t.Error("event logged before the timeout is missing from the event log")
	}
	if fileContains(t, eventPath, "/bin/after-close") {
		t.Error("event written to the event log after it was closed")
	}
	report := lineContaining(output, "/bin/after-close")
	for _, want := range []string{"level=ERROR", "after the log was closed", "submituser=alice"} {
		if !strings.Contains(report, want) {
			t.Errorf("report of the late event = %q, want it to contain %q", report, want)
		}
	}
}

// Every event that races the close ends up in exactly one place: the file, or
// the report.
func TestShutdown_ConcurrentEventsAreWrittenOrReported(t *testing.T) {
	srv, _, eventPath := startEventLogServer(t, "")
	logs := captureAllLogs(t)
	const events = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range events {
		wg.Go(func() {
			<-start
			logAccept(fmt.Sprintf("/bin/race-%03d;", i))
		})
	}

	close(start)
	srv.gracefulShutdown(30 * time.Second)
	wg.Wait()

	written, reported := string(readFile(t, eventPath)), logs.String()
	for i := range events {
		marker := fmt.Sprintf("/bin/race-%03d;", i)
		if n := strings.Count(written, marker) + strings.Count(reported, marker); n != 1 {
			t.Errorf("%s written or reported %d times, want once", marker, n)
		}
	}
}

// Only what was being recorded is reported after the close.
func TestShutdown_UnrecordedEventsAreNotReported(t *testing.T) {
	cases := map[string]struct {
		settings eventlog.Settings
		event    eventlog.EventType
	}{
		"event log off":    {eventlog.Settings{Type: eventlog.TypeNone}, eventlog.Accept},
		"class turned off": {eventlog.Settings{Type: eventlog.TypeLogfile, RejectPriority: "none"}, eventlog.Reject},
		"exits not logged": {eventlog.Settings{Type: eventlog.TypeLogfile}, eventlog.Exit},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() {
				if err := eventlog.Global.Close(); err != nil {
					t.Errorf("event log close: %v", err)
				}
			})
			tc.settings.FilePath = filepath.Join(t.TempDir(), "events.log")
			if err := eventlog.Global.Configure(tc.settings); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			logs := captureAllLogs(t)
			if err := eventlog.Global.Shutdown(); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			eventlog.Global.Log(&eventlog.Event{Type: tc.event, SubmitUser: "alice"})

			if output := logs.String(); output != "" {
				t.Errorf("unrecorded event reported:\n%s", output)
			}
		})
	}
}

// A second Shutdown is harmless, and Configure brings the event log back.
func TestShutdown_EventLogCanBeConfiguredAgain(t *testing.T) {
	t.Cleanup(func() {
		if err := eventlog.Global.Close(); err != nil {
			t.Errorf("event log close: %v", err)
		}
	})
	settings := eventlog.SettingsFrom(&config.Config{})
	settings.Type = eventlog.TypeLogfile
	settings.FilePath = filepath.Join(t.TempDir(), "events.log")
	if err := eventlog.Global.Configure(settings); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	for range 2 {
		if err := eventlog.Global.Shutdown(); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	}
	if err := eventlog.Global.Configure(settings); err != nil {
		t.Fatalf("Configure after Shutdown: %v", err)
	}

	logAccept("/bin/configured-again")

	if !fileContains(t, settings.FilePath, "/bin/configured-again") {
		t.Error("event not written after the event log was configured again")
	}
}

// lineContaining returns the first line of text that contains part, or "".
func lineContaining(text, part string) string {
	lines := strings.Split(text, "\n")
	if i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, part) }); i >= 0 {
		return lines[i]
	}
	return ""
}
