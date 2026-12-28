// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/json_backslash_test.go

//go:build unix

package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"uuid"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"
)

// sudoreplay 1.9.17p2 ends a string at the wrong place when it is written with
// its backslashes doubled, and then neither lists nor replays the session
// (fixed in sudo commit b41891f9c). These put a backslash, and every other
// thing the encoder escapes, at each place in a string where it can matter.
var escapedStrings = map[string]string{
	"backslash alone":             `\`,
	"backslash first":             `\ab`,
	"backslash inside":            `a\b`,
	"backslash last":              `ab\`,
	"two backslashes alone":       `\\`,
	"two backslashes first":       `\\ab`,
	"two backslashes inside":      `a\\b`,
	"two backslashes last":        `ab\\`,
	"three backslashes last":      `ab\\\`,
	"backslash then quote":        `ab\"`,
	"quote then backslash":        `ab"\`,
	"quote last":                  `ab"`,
	"quote alone":                 `"`,
	"text of a hex escape":        "ab\\" + "u005c",
	"text of other escapes":       `\n\t\"\`,
	"newline last":                "ab\n",
	"backslash then newline":      "ab\\\n",
	"newline then backslash":      "ab\n\\",
	"control character last":      "ab\x01",
	"less-than last":              "ab<",
	"invalid byte last":           "ab\xff",
	"invalid byte then backslash": "ab\xff\\",
}

// stringMembers puts a value into each place a client's string can go.
var stringMembers = func() map[string]func(string) *pb.InfoMessage {
	members := map[string]func(string) *pb.InfoMessage{
		"unknown value": func(v string) *pb.InfoMessage { return strInfoMsg("logsh_session", v) },
		"unknown key":   func(v string) *pb.InfoMessage { return strInfoMsg(v, "value") },
		"unknown list":  func(v string) *pb.InfoMessage { return listInfoMsg("logsh_list", "a", v) },
	}
	for _, key := range []string{
		"command", "runchroot", "runcwd", "rungroup", "runuser", "source",
		"submitcwd", "submitgroup", "submithost", "submituser", "ttyname",
	} {
		members[key] = func(v string) *pb.InfoMessage { return strInfoMsg(key, v) }
	}
	for _, key := range []string{"runargv", "runenv", "runenv_override", "submitenv"} {
		members[key] = func(v string) *pb.InfoMessage { return listInfoMsg(key, v, "between", v) }
	}
	return members
}()

func listInfoMsg(key string, values ...string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: values},
	}}
}

// recorded is the member an entry is written as, as a JSON reader must see it.
func recorded(info *pb.InfoMessage) (string, any) {
	key := eventlog.EscapeInvalidUTF8(info.GetKey())
	if list := info.GetStrlistval(); list != nil {
		values := make([]any, len(list.GetStrings()))
		for i, v := range list.GetStrings() {
			values[i] = eventlog.EscapeInvalidUTF8(v)
		}
		return key, values
	}
	return key, eventlog.EscapeInvalidUTF8(info.GetStrval())
}

// requireNoDoubledBackslash asserts that data holds no backslash written the
// way the released sudoreplay misreads.
func requireNoDoubledBackslash(t *testing.T, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte(`\\`)) {
		t.Errorf("a backslash is written doubled: %s", data)
	}
}

func requireJSONMember(t *testing.T, data []byte, key string, want any) {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatalf("not JSON: %v: %s", err, data)
	}
	if got := record[key]; !reflect.DeepEqual(got, want) {
		t.Errorf("member %q = %#v, want %#v", key, got, want)
	}
}

func readSessionFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

// requireSudoreplayReads lists the session below logDir and plays it back.
func requireSudoreplayReads(t *testing.T, logDir, sessionDir string) {
	t.Helper()
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Log("sudoreplay is not installed: the session was not listed or replayed")
		return
	}
	list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", logDir, "-l").CombinedOutput()
	if err != nil || !bytes.Contains(list, []byte("TSID=")) {
		t.Errorf("sudoreplay -l: %v, output %q, want the session listed", err, list)
	}
	replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
		"-d", filepath.Dir(sessionDir), filepath.Base(sessionDir)).CombinedOutput()
	if err != nil || !strings.Contains(string(replayed), "REPLAYED-OUTPUT") {
		t.Errorf("sudoreplay cannot replay the session: %v, output %q", err, replayed)
	}
}

func TestEveryStringMemberStaysReadable(t *testing.T) {
	t.Parallel()
	for member, entry := range stringMembers {
		for shape, value := range escapedStrings {
			t.Run(member+"/"+shape, func(t *testing.T) {
				t.Parallel()
				info := entry(value)
				cfg := eventTestConfig(t)
				accept := acceptSending(info)
				s, err := NewSession(uuid.NewV4(), accept, cfg)
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
				send(t, s, outputMsg("REPLAYED-OUTPUT\n"))
				key, want := recorded(info)
				requireLog := func() {
					data := readSessionFile(t, s.sessionDir, fileLogJSON)
					requireNoDoubledBackslash(t, data)
					requireJSONMember(t, data, key, want)
					requireSudoreplayReads(t, cfg.LogDirectory, s.sessionDir)
				}
				// The exit rewrites the file.
				requireLog()
				send(t, s, exitClientMsg())
				requireLog()
				if err := s.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		}
	}
}

// An event-only session's log.json and the records in events.jsonl are written
// by their own callers.
func TestEventRecordsWriteNoDoubledBackslash(t *testing.T) {
	const value = `ab\`
	cfg := eventTestConfig(t)
	accept := acceptSending(strInfoMsg("source", value))
	accept.ExpectIobufs = false
	s, err := NewEventSession(uuid.NewV4(), accept, cfg)
	if err != nil {
		t.Fatalf("NewEventSession: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1}, Reason: value, InfoMsgs: accept.InfoMsgs,
	}}})

	data := readSessionFile(t, s.sessionDir, fileLogJSON)
	requireNoDoubledBackslash(t, data)
	requireJSONMember(t, data, "source", value)

	line := readSessionFile(t, s.sessionDir, fileEvents)
	requireNoDoubledBackslash(t, line)
	requireJSONMember(t, line, "reason", value)
}

// What the server writes itself goes through the same encoder: a certificate
// subject holds a backslash wherever a name holds a comma.
func TestServerWrittenStringsStayReadable(t *testing.T) {
	peer := sessions.Peer{
		Address: "192.0.2.1:1",
		Certificate: &sessions.PeerCertificate{
			Subject:  `CN=a\,O=b\`,
			DNSNames: []string{`host\`},
		},
	}
	cfg := eventTestConfig(t)
	cfg.LogDirectory = filepath.Join(cfg.LogDirectory, `logs\`)
	accept := createTestAcceptMessage()
	s, err := NewSession(uuid.NewV4(), accept, cfg, WithPeer(peer))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
	send(t, s, outputMsg("REPLAYED-OUTPUT\n"))

	data := readSessionFile(t, s.sessionDir, fileLogJSON)
	requireNoDoubledBackslash(t, data)
	var record struct {
		Peer sessions.Peer `json:"server_peer"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatalf("log.json: %v", err)
	}
	if record.Peer.Certificate == nil || record.Peer.Certificate.Subject != peer.Certificate.Subject ||
		!slices.Equal(record.Peer.Certificate.DNSNames, peer.Certificate.DNSNames) {
		t.Errorf("server_peer = %+v, want %+v", record.Peer, peer)
	}
	requireSudoreplayReads(t, cfg.LogDirectory, s.sessionDir)
}

// A restart reads log.json and writes it again. A record an earlier release
// wrote with doubled backslashes is rewritten in the readable form, and no
// string in it changes.
func TestRestartRewritesStringsReadably(t *testing.T) {
	const value = `ab\\\`
	cfg := eventTestConfig(t)
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "REPLAYED-OUTPUT\n"))
	var record map[string]any
	if err := json.Unmarshal(readSessionFile(t, s.sessionDir, fileLogJSON), &record); err != nil {
		t.Fatalf("log.json: %v", err)
	}
	record["source"] = value
	old, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(s.sessionDir, fileLogJSON), old, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	r := resumeSession(t, cfg, s.LogID(), 1)
	send(t, r, exitClientMsg())
	data := readSessionFile(t, s.sessionDir, fileLogJSON)
	requireNoDoubledBackslash(t, data)
	requireJSONMember(t, data, "source", value)
	requireSudoreplayReads(t, cfg.LogDirectory, s.sessionDir)
}

// sudoreplay reads the escape back as the backslash the client sent. Its list
// shows the command as it was, and doubles a backslash in an argument itself.
func TestSudoreplayShowsBackslashesAsSent(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	cfg := eventTestConfig(t)
	accept := acceptSending(strInfoMsg("command", `/opt/a\b\`))
	accept.InfoMsgs = append(slices.DeleteFunc(accept.InfoMsgs, func(m *pb.InfoMessage) bool {
		return m.GetKey() == "runargv"
	}), listInfoMsg("runargv", "b", `C:\dir\`))
	s := startSession(t, cfg, accept)
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
	if want := `COMMAND=/opt/a\b\ C:\\dir\\`; err != nil || !strings.Contains(string(list), want) {
		t.Errorf("sudoreplay -l: %v, output %q, want %q", err, list, want)
	}
}
