// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/number_list_test.go
package storage

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"uuid"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

func numListInfo(key string, numbers ...int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numlistval{
		Numlistval: &pb.InfoMessage_NumberList{Numbers: numbers},
	}}
}

func numListAccept(extra ...*pb.InfoMessage) *pb.AcceptMessage {
	accept := createTestAcceptMessage()
	accept.ExpectIobufs = true
	accept.InfoMsgs = append(accept.InfoMsgs, extra...)
	return accept
}

// groupLists are what a client sends about the groups a command ran with,
// beside values that test the edges of the encoding.
func groupLists() []*pb.InfoMessage {
	return []*pb.InfoMessage{
		numListInfo("rungids", 0, 27, math.MaxUint32-1),
		numListInfo("submitgids", 1000),
		numListInfo("emptyids"),
		numListInfo("wideids", math.MinInt64, 1<<53+1, math.MaxInt64),
	}
}

var wantGroupLists = map[string]string{
	"rungids":    "[0,27,4294967294]",
	"submitgids": "[1000]",
	"emptyids":   "[]",
	"wideids":    "[-9223372036854775808,9007199254740993,9223372036854775807]",
}

// assertMembers compares members of a JSON object by their compact encoding, so
// that a number that lost precision does not pass.
func assertMembers(t *testing.T, where string, object []byte, want map[string]string) {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(object, &members); err != nil {
		t.Fatalf("%s: %v: %q", where, err, object)
	}
	for key, value := range want {
		var got bytes.Buffer
		if err := json.Compact(&got, members[key]); err != nil || got.String() != value {
			t.Errorf("%s: %s = %q, want %s", where, key, members[key], value)
		}
	}
}

func assertLogJSONMembers(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, fileLogJSON))
	if err != nil {
		t.Fatalf("read log.json: %v", err)
	}
	assertMembers(t, fileLogJSON, data, want)
}

func startNumberListSession(t *testing.T, cfg *config.LocalStorageConfig, accept *pb.AcceptMessage) *Session {
	t.Helper()
	s, err := NewSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	mustHandle(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
	return s
}

func restartNumberListSession(t *testing.T, cfg *config.LocalStorageConfig, logID string) *Session {
	t.Helper()
	s, err := NewRestartSession(&pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvNsec: 100}}, cfg)
	if err != nil {
		t.Fatalf("NewRestartSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestNumberListInfoValuesStayInLogJSON(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.IologDir, cfg.IologFile = cfg.LogDirectory, "%{seq}"
	s := startNumberListSession(t, cfg, numListAccept(groupLists()...))
	assertLogJSONMembers(t, s.sessionDir, wantGroupLists)

	mustHandle(t, s, ioMsg("ttyout", 100, "GROUP-OUTPUT\n"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	resumed := restartNumberListSession(t, cfg, s.LogID())
	accept, err := resumed.OpeningAccept()
	if err != nil {
		t.Fatalf("OpeningAccept: %v", err)
	}
	for _, info := range accept.GetInfoMsgs() {
		if key := info.GetKey(); key == "rungids" || key == "submitgids" || key == "wideids" {
			t.Errorf("OpeningAccept reports %s as %v, want it left out", key, info.GetValue())
		}
	}
	mustHandle(t, resumed, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}})
	assertLogJSONMembers(t, s.sessionDir, wantGroupLists)
	assertSudoReadableLogJSON(t, s.sessionDir)
	assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "GROUP-OUTPUT")
}

func TestNumberListInfoValuesOfAnEventOnlySessionAreRecorded(t *testing.T) {
	cfg := eventTestConfig(t)
	accept := numListAccept(groupLists()...)
	accept.ExpectIobufs = false
	s, err := NewEventSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		t.Fatalf("NewEventSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	assertLogJSONMembers(t, s.sessionDir, wantGroupLists)

	if _, err := s.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}); err != nil {
		t.Fatalf("ExitMessage: %v", err)
	}
	assertLogJSONMembers(t, s.sessionDir, wantGroupLists)
}

func TestNumberListInfoValuesOfLaterEventsAreRecorded(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startNumberListSession(t, cfg, numListAccept())
	accept := numListAccept(groupLists()...)
	mustHandle(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
	mustHandle(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: accept.GetSubmitTime(), Reason: "no", InfoMsgs: accept.GetInfoMsgs(),
	}}})
	mustHandle(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: accept.GetSubmitTime(), Reason: "alert", InfoMsgs: accept.GetInfoMsgs(),
	}}})

	data, err := os.ReadFile(filepath.Join(s.sessionDir, fileEvents))
	if err != nil {
		t.Fatalf("read %s: %v", fileEvents, err)
	}
	var kinds []string
	for line := range bytes.Lines(data) {
		var record struct {
			Type string          `json:"type"`
			Info json.RawMessage `json:"info"`
		}
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("%s: %v: %q", fileEvents, err, line)
		}
		kinds = append(kinds, record.Type)
		// An alert nests its info; the sub-command records are flat.
		object := []byte(record.Info)
		if object == nil {
			object = line
		}
		assertMembers(t, record.Type, object, wantGroupLists)
	}
	if want := []string{eventSubCommandAccept, eventSubCommandReject, eventAlert}; !slices.Equal(kinds, want) {
		t.Errorf("records = %q, want %q", kinds, want)
	}
}

// A list of numbers under a key sudo reads as text or as one number would make
// sudoreplay refuse the whole log.json, and would displace the value the
// session is identified by.
func TestNumberListCannotReplaceATypedMember(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.IologDir, cfg.IologFile = cfg.LogDirectory, "%{seq}"
	var hostile []*pb.InfoMessage
	for _, key := range []string{
		"command", "submituser", "submithost", "submitcwd", "submitgroup", "runuser",
		"runuid", "rungid", "runargv", "runenv", "submitenv", "lines", "columns",
		"ttyname", "timestamp", "exit_value", "signal", "uuid", "iolog_path", "",
	} {
		hostile = append(hostile, numListInfo(key, 1, 2))
	}
	s := startNumberListSession(t, cfg, numListAccept(hostile...))
	mustHandle(t, s, ioMsg("ttyout", 100, "TYPED-OUTPUT\n"))

	data, err := os.ReadFile(filepath.Join(s.sessionDir, fileLogJSON))
	if err != nil {
		t.Fatalf("read log.json: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatalf("unmarshal log.json: %v", err)
	}
	for key, value := range meta {
		if list, ok := value.([]any); ok && len(list) == 2 && list[0] == float64(1) {
			t.Errorf("log.json %q holds the number list", key)
		}
	}
	if meta["command"] != "/bin/ls" || meta["submituser"] != "testuser" || meta["submitgroup"] != "testuser" {
		t.Errorf("command=%v submituser=%v submitgroup=%v, want the strings the client sent",
			meta["command"], meta["submituser"], meta["submitgroup"])
	}
	// A resumed session reads log.json back, and a forged exit_value would end
	// it.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	restartNumberListSession(t, cfg, s.LogID())
	assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "TYPED-OUTPUT")
}
