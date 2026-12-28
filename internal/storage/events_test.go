// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/events_test.go

//go:build unix

package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"uuid"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

// readEvents returns the records of dir's event sidecar, only those of the
// given type unless kind is empty. Every line must be one complete JSON object.
func readEvents(t *testing.T, dir, kind string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, fileEvents))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read %s: %v", fileEvents, err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatalf("%s does not end with a newline: %q", fileEvents, data)
	}
	var records []map[string]any
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("%s line is not a JSON object: %v: %q", fileEvents, err, line)
		}
		if kind == "" || record["type"] == kind {
			records = append(records, record)
		}
	}
	return records
}

// assertSudoReadableLogJSON holds log.json to the shape sudo's parser accepts
// (lib/eventlog/parse_json.c): no array may hold an object or another array,
// and the only objects are the two timespecs.
func assertSudoReadableLogJSON(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, fileLogJSON))
	if err != nil {
		t.Fatalf("read log.json: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatalf("unmarshal log.json: %v", err)
	}
	isScalar := func(v any) bool {
		switch v.(type) {
		case map[string]any, []any:
			return false
		}
		return true
	}
	for key, value := range meta {
		switch v := value.(type) {
		case []any:
			for _, element := range v {
				if !isScalar(element) {
					t.Errorf("log.json %q holds a %T inside an array", key, element)
				}
			}
		case map[string]any:
			if key != "timestamp" && key != "run_time" {
				t.Errorf("log.json %q is an object", key)
			}
			for name, element := range v {
				if !isScalar(element) {
					t.Errorf("log.json %q.%q is a %T", key, name, element)
				}
			}
		}
	}
}

// assertSudoreplayReads lists and replays the session with the real sudoreplay,
// where one is installed.
func assertSudoreplayReads(t *testing.T, logDir, sessionDir, output string) {
	t.Helper()
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Log("sudoreplay is not installed; checked the file shape only")
		return
	}
	listed, err := exec.CommandContext(t.Context(), sudoreplay, "-d", logDir, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(listed), "COMMAND=/bin/ls") {
		t.Errorf("sudoreplay -l does not list the session: err=%v output=%q", err, listed)
	}
	replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
		"-d", filepath.Dir(sessionDir), filepath.Base(sessionDir)).CombinedOutput()
	if err != nil || !strings.Contains(string(replayed), output) {
		t.Errorf("sudoreplay cannot replay the session: err=%v output=%q", err, replayed)
	}
}

func eventTestConfig(t *testing.T) *config.LocalStorageConfig {
	t.Helper()
	return &config.LocalStorageConfig{LogDirectory: t.TempDir(), IologMode: 0o600}
}

func startEventSession(t *testing.T, cfg *config.LocalStorageConfig) *EventSession {
	t.Helper()
	s, err := NewEventSession(uuid.NewV4(), createTestAcceptMessage(), cfg)
	if err != nil {
		t.Fatalf("NewEventSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

type messageHandler interface {
	HandleClientMessage(*pb.ClientMessage) (*pb.ServerMessage, error)
}

func send(t *testing.T, s messageHandler, msg *pb.ClientMessage) {
	t.Helper()
	if _, err := s.HandleClientMessage(msg); err != nil {
		t.Fatalf("HandleClientMessage(%T): %v", msg.Type, err)
	}
}

// restartAfter closes s and resumes it one nanosecond in, which is where the
// single output record sent by outputMsg ends.
func restartAfter(t *testing.T, cfg *config.LocalStorageConfig, s *Session) *Session {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	resumed, err := NewRestartSession(t.Context(), restartAtOneNanosecond(s.LogID()), cfg)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	t.Cleanup(func() { _ = resumed.Close() })
	return resumed
}

func restartAtOneNanosecond(logID string) *pb.RestartMessage {
	return &pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvNsec: 1}}
}

func strInfoMsg(key, value string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: value}}
}

func outputMsg(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvNsec: 1}, Data: []byte(data),
	}}}
}

// identified returns the info values every sub-command record has to carry,
// followed by info, whose entries win where a key repeats.
func identified(info ...*pb.InfoMessage) []*pb.InfoMessage {
	msgs := []*pb.InfoMessage{
		strInfoMsg("submituser", "alice"), strInfoMsg("submithost", "host"),
		strInfoMsg("runuser", "root"), strInfoMsg("command", "/bin/sh"),
	}
	for _, m := range info {
		if i := slices.IndexFunc(msgs, func(have *pb.InfoMessage) bool { return have.GetKey() == m.GetKey() }); i >= 0 {
			msgs[i] = m
		} else {
			msgs = append(msgs, m)
		}
	}
	if !slices.ContainsFunc(msgs, func(m *pb.InfoMessage) bool { return m.GetKey() == "runargv" }) {
		msgs = append(msgs, &pb.InfoMessage{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"sh"}}}})
	}
	return msgs
}

func alertClientMsg(reason string, info ...*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1700000000}, Reason: reason, InfoMsgs: info,
	}}}
}

func subAcceptMsg(info ...*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000001}, InfoMsgs: identified(info...),
	}}}
}

func subRejectMsg(reason string, info ...*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000002}, Reason: reason, InfoMsgs: identified(info...),
	}}}
}

func eventMessages() map[string]*pb.ClientMessage {
	return map[string]*pb.ClientMessage{
		"alert":              alertClientMsg("r"),
		"sub-command accept": subAcceptMsg(strInfoMsg("command", "/bin/ls")),
		"sub-command reject": subRejectMsg("no", strInfoMsg("command", "/bin/rm")),
	}
}

func TestSessionWithEventsStaysReadableBySudoreplay(t *testing.T) {
	list := &pb.InfoMessage{Key: "alerts", Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: []string{"a", "b"}},
	}}
	cases := map[string]struct {
		events  []*pb.ClientMessage
		restart bool
	}{
		"alert":                  {events: []*pb.ClientMessage{alertClientMsg("r")}},
		"alert with info":        {events: []*pb.ClientMessage{alertClientMsg("r", identified(strInfoMsg("command", "/x"), list)...)}},
		"sub-command accept":     {events: []*pb.ClientMessage{subAcceptMsg(strInfoMsg("command", "/bin/ls"))}},
		"sub-command reject":     {events: []*pb.ClientMessage{subRejectMsg("no", list)}},
		"restart":                {restart: true},
		"restart then events":    {restart: true, events: []*pb.ClientMessage{alertClientMsg("r"), subAcceptMsg()}},
		"every kind, repeatedly": {events: slices.Repeat([]*pb.ClientMessage{alertClientMsg("r"), subAcceptMsg(), subRejectMsg("no")}, 3)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := startSession(t, cfg, createTestAcceptMessage())
			send(t, s, outputMsg("VISIBLE\n"))
			if tc.restart {
				s = restartAfter(t, cfg, s)
			}
			for _, event := range tc.events {
				send(t, s, event)
			}
			assertSudoReadableLogJSON(t, s.sessionDir) // before the exit, too
			send(t, s, exitClientMsg())

			assertSudoReadableLogJSON(t, s.sessionDir)
			assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "VISIBLE")

			want := len(tc.events)
			if tc.restart {
				want++
			}
			if got := readEvents(t, s.sessionDir, ""); len(got) != want {
				t.Errorf("%s holds %d records, want %d: %v", fileEvents, len(got), want, got)
			}
		})
	}
}

func TestEventSidecarRecordsEventsInOrder(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("x"))
	started := time.Now().Add(-time.Second)

	// A newline in a value must not start a new record.
	forged := []*pb.InfoMessage{
		strInfoMsg("command", "/bin/a\n{\"type\":\"restart\"}"),
	}
	send(t, s, alertClientMsg("line one\nline two", identified(forged...)...))
	send(t, s, subAcceptMsg(forged...))
	send(t, s, subRejectMsg("denied", forged...))
	s = restartAfter(t, cfg, s)

	records := readEvents(t, s.sessionDir, "")
	var kinds []any
	for _, record := range records {
		kinds = append(kinds, record["type"])
		stamp, ok := record["received_at"].(string)
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil || !strings.HasSuffix(stamp, "Z") || at.Before(started) {
			t.Errorf("received_at = %v, want a current UTC RFC 3339 time", record["received_at"])
		}
	}
	wantKinds := []any{eventAlert, eventSubCommandAccept, eventSubCommandReject, eventRestart}
	if !slices.Equal(kinds, wantKinds) {
		t.Fatalf("record types = %v, want %v", kinds, wantKinds)
	}

	alert, accept, reject, restart := records[0], records[1], records[2], records[3]
	if alert["reason"] != "line one\nline two" || alert["alert_time"] != "2023-11-14T22:13:20Z" {
		t.Errorf("alert = %v", alert)
	}
	if info, ok := alert["info"].(map[string]any); !ok || info["command"] != "/bin/a\n{\"type\":\"restart\"}" {
		t.Errorf("alert info = %v, want the client's command kept", alert["info"])
	}
	if accept["event_type"] != "accept" || accept["submit_time"] != "2023-11-14T22:13:21Z" ||
		accept["command"] != "/bin/a\n{\"type\":\"restart\"}" {
		t.Errorf("sub-command accept = %v", accept)
	}
	if reject["event_type"] != "reject" || reject["reason"] != "denied" ||
		reject["submit_time"] != "2023-11-14T22:13:22Z" {
		t.Errorf("sub-command reject = %v", reject)
	}
	if restart["time"] == nil || restart["resume_point_sec"] != float64(0) || restart["resume_point_nsec"] != float64(1) {
		t.Errorf("restart = %v", restart)
	}
}

func TestEventSessionRecordsEventsInSidecar(t *testing.T) {
	s := startEventSession(t, eventTestConfig(t))
	before := statFile(t, s.sessionDir, fileLogJSON)

	send(t, s, alertClientMsg("r"))
	send(t, s, subAcceptMsg(strInfoMsg("command", "/bin/ls")))
	send(t, s, subRejectMsg("no"))

	if after := statFile(t, s.sessionDir, fileLogJSON); !os.SameFile(before, after) {
		t.Error("log.json was rewritten by an event")
	}
	send(t, s, exitClientMsg())
	assertSudoReadableLogJSON(t, s.sessionDir)

	var kinds []any
	for _, record := range readEvents(t, s.sessionDir, "") {
		kinds = append(kinds, record["type"])
	}
	want := []any{eventAlert, eventSubCommandAccept, eventSubCommandReject}
	if !slices.Equal(kinds, want) {
		t.Errorf("record types = %v, want %v", kinds, want)
	}
}

func statFile(t *testing.T, dir, name string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("stat %s: %v", name, err)
	}
	return info
}

func TestEventSidecarAppearsOnlyWithAnEventAndHasTheConfiguredMode(t *testing.T) {
	for _, mode := range []uint32{0o600, 0o640} {
		t.Run(strconv.FormatUint(uint64(mode), 8), func(t *testing.T) {
			cfg := eventTestConfig(t)
			cfg.IologMode = mode
			s := startSession(t, cfg, createTestAcceptMessage())
			if _, err := os.Lstat(filepath.Join(s.sessionDir, fileEvents)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s exists before any event: %v", fileEvents, err)
			}
			send(t, s, alertClientMsg("r"))
			// uuid is created the same way, so both see the same umask.
			want := statFile(t, s.sessionDir, fileUUID).Mode()
			if got := statFile(t, s.sessionDir, fileEvents).Mode(); got != want {
				t.Errorf("%s mode = %v, want %v", fileEvents, got, want)
			}
		})
	}
}

// shortWriter stores half of a record and then fails, as a full disk does.
type shortWriter struct{ sidecarFile }

func (w shortWriter) Write(p []byte) (int, error) {
	n, err := w.sidecarFile.Write(p[:len(p)/2])
	return n, errors.Join(err, syscall.ENOSPC)
}

func TestEventWriteFailureFailsTheMessageAndLeavesNoPartialRecord(t *testing.T) {
	kinds := map[string]func(t *testing.T) (messageHandler, *eventSidecar, string){
		"I/O session": func(t *testing.T) (messageHandler, *eventSidecar, string) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			return s, &s.events, s.sessionDir
		},
		"event-only session": func(t *testing.T) (messageHandler, *eventSidecar, string) {
			s := startEventSession(t, eventTestConfig(t))
			return s, &s.events, s.sessionDir
		},
	}
	for kind, start := range kinds {
		for name, msg := range eventMessages() {
			t.Run(kind+"/"+name, func(t *testing.T) {
				s, events, dir := start(t)
				send(t, s, alertClientMsg("stored before"))
				events.file = shortWriter{events.file}

				resp, err := s.HandleClientMessage(msg)
				if !errors.Is(err, syscall.ENOSPC) || resp != nil {
					t.Fatalf("got response %v, error %v; want no response and ENOSPC", resp, err)
				}
				if got := readEvents(t, dir, ""); len(got) != 1 {
					t.Fatalf("after the failed write the sidecar holds %v, want only the first record", got)
				}

				// The session stops at its first failure; the sidecar itself has
				// recovered.
				assertSessionStopped(t, s)
				appendAlert(t, events, "stored after")
				got := readEvents(t, dir, "")
				if len(got) != 2 || got[0]["reason"] != "stored before" || got[1]["reason"] != "stored after" {
					t.Errorf("records = %v", got)
				}
			})
		}
	}
}

func TestEventSidecarThatCannotBeOpenedFailsTheMessage(t *testing.T) {
	for name, msg := range eventMessages() {
		t.Run(name, func(t *testing.T) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			if err := os.Mkdir(filepath.Join(s.sessionDir, fileEvents), 0o700); err != nil {
				t.Fatal(err)
			}
			resp, err := s.HandleClientMessage(msg)
			if !errors.Is(err, errNotRegularFile) || resp != nil {
				t.Errorf("got response %v, error %v; want no response and errNotRegularFile", resp, err)
			}
		})
	}
}

func TestEventAfterCloseFails(t *testing.T) {
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	send(t, s, alertClientMsg("r"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HandleClientMessage(alertClientMsg("late")); !errors.Is(err, os.ErrClosed) {
		t.Errorf("error = %v, want os.ErrClosed", err)
	}
	if got := readEvents(t, s.sessionDir, ""); len(got) != 1 {
		t.Errorf("records = %v, want one", got)
	}
}

func TestEventSidecarDoesNotFollowSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "victim")
	targets := map[string]string{
		"file outside the session": outside,
		"log.json":                 fileLogJSON,
		"timing":                   fileTiming,
		"missing file inside":      "elsewhere",
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			send(t, s, outputMsg("x"))
			if err := os.Symlink(target, filepath.Join(s.sessionDir, fileEvents)); err != nil {
				t.Fatal(err)
			}
			path := target
			if !filepath.IsAbs(path) {
				path = filepath.Join(s.sessionDir, target)
			}
			before, beforeErr := os.ReadFile(path)

			if _, err := s.HandleClientMessage(alertClientMsg("r")); err == nil {
				t.Error("alert written through a symlink was acknowledged")
			}
			after, afterErr := os.ReadFile(path)
			if !bytes.Equal(before, after) || (beforeErr == nil) != (afterErr == nil) {
				t.Errorf("symlink target changed: %q (%v) to %q (%v)", before, beforeErr, after, afterErr)
			}
		})
	}
}

func TestEventSidecarRefusesFIFO(t *testing.T) {
	s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
	if err := syscall.Mkfifo(filepath.Join(s.sessionDir, fileEvents), 0o600); err != nil {
		t.Fatal(err)
	}
	// Opening it for writing would block for a reader that never comes.
	if _, err := s.HandleClientMessage(alertClientMsg("r")); !errors.Is(err, errNotRegularFile) {
		t.Errorf("error = %v, want errNotRegularFile", err)
	}
}

func TestRestartAppendsToSidecarAndLeavesEarlierLogJSONKeysAlone(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("x"))
	send(t, s, alertClientMsg("before restart"))

	// A session recorded by an earlier release has its events in log.json.
	path := filepath.Join(s.sessionDir, fileLogJSON)
	legacy := map[string]any{
		"alerts":       []any{map[string]any{"reason": "old"}},
		"sub_commands": []any{map[string]any{"event_type": "accept"}},
		"restarts":     []any{map[string]any{"resume_point_sec": float64(0)}},
	}
	var meta map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	maps.Copy(meta, legacy)
	data, err = json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	s = restartAfter(t, cfg, s)
	send(t, s, alertClientMsg("after restart"))
	send(t, s, subAcceptMsg())
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Errorf("log.json changed before the exit: err=%v\n%s", err, got)
	}
	send(t, s, exitClientMsg())

	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var final map[string]any
	if err := json.Unmarshal(data, &final); err != nil {
		t.Fatal(err)
	}
	for key, want := range legacy {
		got, _ := json.Marshal(final[key])
		wantJSON, _ := json.Marshal(want)
		if !bytes.Equal(got, wantJSON) {
			t.Errorf("log.json %q = %s, want it unchanged: %s", key, got, wantJSON)
		}
	}

	var kinds []any
	for _, record := range readEvents(t, s.sessionDir, "") {
		kinds = append(kinds, record["type"])
	}
	want := []any{eventAlert, eventRestart, eventAlert, eventSubCommandAccept}
	if !slices.Equal(kinds, want) {
		t.Errorf("record types = %v, want %v", kinds, want)
	}
}

// snapshot reads every regular file of a session directory.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

func TestRestartThatCannotBeRecordedIsRefused(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("x"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	sidecar := filepath.Join(s.sessionDir, fileEvents)
	if err := os.Mkdir(sidecar, 0o700); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, s.sessionDir)

	if resumed, err := NewRestartSession(t.Context(), restartAtOneNanosecond(s.LogID()), cfg); err == nil {
		_ = resumed.Close()
		t.Fatal("restart accepted although it could not be recorded")
	}
	if after := snapshot(t, s.sessionDir); !maps.Equal(before, after) {
		t.Errorf("refused restart changed the session: %q to %q", before, after)
	}

	// The refusal releases the session, so it can be resumed once repaired.
	if err := os.Remove(sidecar); err != nil {
		t.Fatal(err)
	}
	resumed, err := NewRestartSession(t.Context(), restartAtOneNanosecond(s.LogID()), cfg)
	if err != nil {
		t.Fatalf("restart after repair: %v", err)
	}
	if err := resumed.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEventAfterPartialLineStartsANewLine(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("x"))
	send(t, s, alertClientMsg("complete"))

	// A crash part way through a write leaves an unterminated line.
	path := filepath.Join(s.sessionDir, fileEvents)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	torn := append(whole, `{"type":"alert","rea`...)
	if err := os.WriteFile(path, torn, 0o600); err != nil {
		t.Fatal(err)
	}

	s = restartAfter(t, cfg, s)
	send(t, s, alertClientMsg("next"))

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := bytes.CutPrefix(data, append(torn, '\n'))
	if !ok {
		t.Fatalf("sidecar no longer starts with what was there: %q", data)
	}
	lines := bytes.Split(bytes.TrimSuffix(rest, []byte("\n")), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("got %d lines after the partial one, want the restart and the alert: %q", len(lines), rest)
	}
	for _, line := range lines {
		if !json.Valid(line) {
			t.Errorf("record joined to the partial line: %q", line)
		}
	}
}

func TestNewSessionInReusedDirectoryDoesNotInheritEvents(t *testing.T) {
	constructors := map[string]func(t *testing.T, cfg *config.LocalStorageConfig) (messageHandler, func() error){
		"I/O session": func(t *testing.T, cfg *config.LocalStorageConfig) (messageHandler, func() error) {
			s := startSession(t, cfg, createTestAcceptMessage())
			return s, s.Close
		},
		"event-only session": func(t *testing.T, cfg *config.LocalStorageConfig) (messageHandler, func() error) {
			s := startEventSession(t, cfg)
			return s, s.Close
		},
	}
	for name, start := range constructors {
		t.Run(name, func(t *testing.T) {
			cfg, sessionDir := fixedPathConfig(t)
			first, closeFirst := start(t, cfg)
			send(t, first, alertClientMsg("first session"))
			if err := closeFirst(); err != nil {
				t.Fatal(err)
			}

			second, _ := start(t, cfg)
			if got := readEvents(t, sessionDir, ""); len(got) != 0 {
				t.Fatalf("new session starts with %v", got)
			}
			send(t, second, alertClientMsg("second session"))
			got := readEvents(t, sessionDir, "")
			if len(got) != 1 || got[0]["reason"] != "second session" {
				t.Errorf("records = %v, want only the second session's", got)
			}
		})
	}
}

func TestConcurrentEventsAreStoredWhole(t *testing.T) {
	s := startEventSession(t, eventTestConfig(t))
	reason := strings.Repeat("x", 64<<10)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				if _, err := s.HandleClientMessage(alertClientMsg(reason)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()

	got := readEvents(t, s.sessionDir, eventAlert)
	if len(got) != 80 {
		t.Fatalf("got %d records, want 80", len(got))
	}
}

// countingFile counts the bytes written through it.
type countingFile struct {
	sidecarFile
	written int64
}

func (f *countingFile) Write(p []byte) (int, error) {
	n, err := f.sidecarFile.Write(p)
	f.written += int64(n)
	return n, err
}

// An event must cost its own size on disk and nothing in memory, however many
// came before it.
func TestEventCostDoesNotGrowWithTheNumberOfEvents(t *testing.T) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const (
		events = 10_000
		size   = 4 << 10
		// Room for the fields the server adds around the client's bytes.
		perRecord = size + 256
	)
	msg := alertClientMsg(strings.Repeat("A", size))

	for name, event := range map[string]*pb.ClientMessage{
		"alert":       msg,
		"sub-command": subAcceptMsg(strInfoMsg("note", strings.Repeat("A", size))),
	} {
		t.Run(name, func(t *testing.T) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			send(t, s, event)
			counter := &countingFile{sidecarFile: s.events.file}
			s.events.file = counter

			first := statFile(t, s.sessionDir, fileEvents).Size()
			logJSON := statFile(t, s.sessionDir, fileLogJSON)
			keys := len(s.logMeta)
			heap := liveHeap()

			for range events - 1 {
				send(t, s, event)
			}

			// 40 MiB have been recorded; keeping them would show here.
			if grown := liveHeap() - heap; grown > 4<<20 {
				t.Errorf("heap grew by %d bytes over %d events", grown, events)
			}
			if len(s.logMeta) != keys {
				t.Errorf("session metadata grew from %d keys to %d", keys, len(s.logMeta))
			}
			total := statFile(t, s.sessionDir, fileEvents).Size()
			if total > events*perRecord {
				t.Errorf("%s is %d bytes for %d events of %d", fileEvents, total, events, size)
			}
			if counter.written != total-first {
				t.Errorf("wrote %d bytes to add %d", counter.written, total-first)
			}
			after := statFile(t, s.sessionDir, fileLogJSON)
			if !os.SameFile(logJSON, after) || after.Size() != logJSON.Size() {
				t.Errorf("log.json was rewritten: %d bytes to %d", logJSON.Size(), after.Size())
			}
		})
	}
}

func liveHeap() int64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}
