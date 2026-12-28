// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// eventRecordsToFile points the event log at a JSON logfile for one test and
// returns a reader of the records that landed there.
func eventRecordsToFile(t *testing.T) func() []map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.log")
	if err := eventlog.Global.Configure(eventlog.Settings{
		Type:     eventlog.TypeLogfile,
		Format:   eventlog.FormatJSON,
		FilePath: path,
		LogExit:  true,
		FileMode: 0o600,
	}); err != nil {
		t.Fatalf("configure event log: %v", err)
	}
	t.Cleanup(func() { _ = eventlog.Global.Close() })
	return func() []map[string]any {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read event log: %v", err)
		}
		var records []map[string]any
		for line := range strings.Lines(string(data)) {
			start := strings.IndexByte(line, '{')
			if start < 0 {
				t.Fatalf("event log line is not a record: %q", line)
			}
			var record map[string]any
			if err := json.Unmarshal([]byte(line[start:]), &record); err != nil {
				t.Fatalf("event log line %q: %v", line, err)
			}
			records = append(records, record)
		}
		return records
	}
}

// acceptWith returns a complete accept with the given info entries replaced;
// an empty string removes the entry.
func acceptWith(expectIobufs bool, replace map[string]string) *pb.ClientMessage {
	msg := acceptFrom("alice", expectIobufs)
	accept := msg.GetAcceptMsg()
	values := map[string]string{
		"submituser": "alice", "submithost": "host",
		"runuser": "root", "command": "/bin/sh",
	}
	maps.Copy(values, replace)
	accept.InfoMsgs = nil
	for k, v := range values {
		if v != "" {
			accept.InfoMsgs = append(accept.InfoMsgs,
				&pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}})
		}
	}
	return msg
}

// failingSession answers every message with err, or with reply.
type failingSession struct {
	reply *pb.ServerMessage
	err   error
}

func (s failingSession) HandleClientMessage(*pb.ClientMessage) (*pb.ServerMessage, error) {
	return s.reply, s.err
}

func (failingSession) Close() error { return nil }

func localSessionReturning(session SessionHandler, err error) func(*Handler) {
	return func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return session, err
		}
	}
}

func relaySessionReturning(session SessionHandler, err error) func(*Handler) {
	return func(h *Handler) {
		h.sessionFactories.newRelaySession = func(uuid.UUID, *pb.AcceptMessage, *config.RelayConfig) (SessionHandler, error) {
			return session, err
		}
	}
}

// TestRefusedCommandIsRecordedOnce walks every way an accept is answered with
// an error: each leaves one alert naming the command, the user and the cause,
// and nothing that says the command was accepted and stored.
func TestRefusedCommandIsRecordedOnce(t *testing.T) {
	relayCfg := func(requireUpstream bool) func(*testing.T) *config.Config {
		return func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), requireUpstream) }
	}
	brokenRelayCache := func(t *testing.T) *config.Config { return relayConfig(fileAsDirectory(t), false) }
	unknownMode := func(t *testing.T) *config.Config {
		cfg := templatedLocalConfig(t)
		cfg.Server.Mode = "bogus"
		return cfg
	}
	disk := errors.New("disk on fire")

	tests := []struct {
		name string
		cfg  func(*testing.T) *config.Config
		// replace changes the info entries of the accept.
		replace map[string]string
		prepare func(*Handler)
		// ioOnly and eventOnly restrict the case to one kind of accept.
		ioOnly    bool
		cause     string
		wantEmpty string // an info key the record cannot carry
	}{
		{name: "upstream required and unreachable", cfg: relayCfg(true), cause: "require_upstream is set"},
		{
			name: "relay factory reports the upstream unreachable", cfg: relayCfg(false),
			prepare: relaySessionReturning(nil, relay.ErrUpstreamUnreachable), cause: "require_upstream is set",
		},
		{name: "relay cache unusable", cfg: brokenRelayCache, cause: "failed to create relay"},
		{name: "local store unusable", cfg: brokenLocalConfig, cause: "failed to create local"},
		{
			name: "local session fails to start", cfg: templatedLocalConfig, ioOnly: true,
			prepare: localSessionReturning(failingSession{err: disk}, nil), cause: "disk on fire",
		},
		{
			name: "local session answers with an error reply", cfg: templatedLocalConfig, ioOnly: true,
			prepare: localSessionReturning(failingSession{reply: &pb.ServerMessage{
				Type: &pb.ServerMessage_Error{Error: "no more"},
			}}, nil), cause: "no more",
		},
		{
			name: "relay session fails to start", cfg: relayCfg(false), ioOnly: true,
			prepare: relaySessionReturning(failingSession{err: disk}, nil), cause: "disk on fire",
		},
		{name: "unknown server mode", cfg: unknownMode, cause: "unknown server mode"},
		{
			name: "no submitting host", cfg: templatedLocalConfig, replace: map[string]string{"submithost": ""},
			cause: "missing required field: submithost", wantEmpty: "submithost",
		},
		{
			name: "no run-as user", cfg: templatedLocalConfig, replace: map[string]string{"runuser": ""},
			cause: "missing required field: runuser", wantEmpty: "runuser",
		},
		{
			name: "no submitting user", cfg: templatedLocalConfig, replace: map[string]string{"submituser": ""},
			cause: "missing required field: submituser", wantEmpty: "submituser",
		},
		{
			name: "no command", cfg: templatedLocalConfig, replace: map[string]string{"command": ""},
			cause: "missing required field: command", wantEmpty: "command",
		},
		{
			name: "host name over its bound", cfg: templatedLocalConfig,
			replace: map[string]string{"submithost": strings.Repeat("h", protocol.HostNameMax+1)},
			cause:   "submithost is 1024 bytes",
		},
	}
	for _, tc := range tests {
		for _, expectIobufs := range []bool{true, false} {
			if tc.ioOnly && !expectIobufs {
				continue
			}
			name := tc.name + ", event only"
			if expectIobufs {
				name = tc.name + ", I/O"
			}
			t.Run(name, func(t *testing.T) {
				records := eventRecordsToFile(t)
				lh := startHandler(t, tc.cfg(t), tc.prepare)

				lh.send(t, acceptWith(expectIobufs, tc.replace))
				if lh.reply(t).GetError() == "" {
					t.Fatal("no error reply")
				}
				lh.expectClosed(t)
				lh.expectReturned(t)

				got := records()
				if len(got) != 1 {
					t.Fatalf("event records = %v, want exactly one", got)
				}
				record := got[0]
				want := map[string]string{"event": "alert", "submituser": "alice", "runuser": "root", "command": "/bin/sh"}
				for k, v := range want {
					if k != tc.wantEmpty && record[k] != v {
						t.Errorf("%s = %v, want %q", k, record[k], v)
					}
				}
				reason, _ := record["reason"].(string)
				if !strings.HasPrefix(reason, refusalReasonPrefix) || !strings.Contains(reason, tc.cause) {
					t.Errorf("reason = %q, want prefix %q and cause %q", reason, refusalReasonPrefix, tc.cause)
				}
				if tsid, ok := record["tsid"]; ok {
					t.Errorf("record names session %v, but none was stored", tsid)
				}
				if h := lh.handler; h.logID != "" || h.acceptInfo != nil {
					t.Errorf("kept logID=%q acceptInfo=%v", h.logID, h.acceptInfo)
				}
			})
		}
	}
}

// TestOversizedFieldIsBoundedInRefusalRecord covers the refusal whose cause is
// the value itself: the record names the command without growing with it.
func TestOversizedFieldIsBoundedInRefusalRecord(t *testing.T) {
	records := eventRecordsToFile(t)
	lh := startHandler(t, templatedLocalConfig(t), nil)

	// One byte of padding puts a two-byte character across the bound.
	command := "/" + strings.Repeat("é", protocol.PathMax)
	lh.send(t, acceptWith(false, map[string]string{"command": command}))
	if lh.reply(t).GetError() == "" {
		t.Fatal("no error reply")
	}
	lh.expectReturned(t)

	got := records()
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	logged, _ := got[0]["command"].(string)
	if len(logged) > protocol.PathMax || len(logged) < protocol.PathMax-1 || !strings.HasPrefix(command, logged) {
		t.Errorf("command logged with %d bytes, want the first %d bytes of it, cut at a character", len(logged), protocol.PathMax)
	}
}

func TestCutToBoundKeepsEveryByteBeforeTheCut(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"short", "abc", "abc"},
		{"at the bound", "abcd", "abcd"},
		{"over", "abcde", "abcd"},
		{"character across the bound", "abcé", "abc"},
		{"character ending at the bound", "abéx", "abé"},
		{"four byte character across the bound", "a\U0001F600", "a"},
		{"bytes that are not UTF-8", "a\xff\xfebcd", "a\xff\xfeb"},
		{"nothing but continuation bytes", "\x80\x80\x80\x80\x80\x80\x80\x80", "\x80"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			maxLen := 4
			if got := cutToBound(tc.in, maxLen); got != tc.want {
				t.Errorf("cutToBound(%q, %d) = %q, want %q", tc.in, maxLen, got, tc.want)
			}
		})
	}
}

// TestRefusedCommandCannotForgeRecords sends line breaks in the fields of a
// refused command to both sinks' formats.
func TestRefusedCommandCannotForgeRecords(t *testing.T) {
	forged := "/bin/true\nJan  1 00:00:00 : root : HOST=elsewhere"
	for _, field := range []string{"command", "submituser", "runuser"} {
		t.Run(field, func(t *testing.T) {
			events := eventLogToFile(t, true)
			lh := startHandler(t, relayConfig(t.TempDir(), true), nil)

			msg := acceptWith(false, map[string]string{field: forged})
			lh.send(t, msg)
			lh.reply(t)
			lh.expectReturned(t)

			assertRefusalRecorded(t, events(), msg)
		})
	}
}

// TestRefusalRecordCarriesTheArguments pins that the alert of a refused
// command says what it was run with, and keeps what is not UTF-8 visible.
func TestRefusalRecordCarriesTheArguments(t *testing.T) {
	records := eventRecordsToFile(t)
	lh := startHandler(t, relayConfig(t.TempDir(), true), nil)

	msg := acceptFrom("alice", false)
	accept := msg.GetAcceptMsg()
	accept.InfoMsgs = append(accept.InfoMsgs, &pb.InfoMessage{
		Key: "runargv",
		Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{
			Strings: []string{"sh", "-c", "rm -rf /var/log/audit/" + string([]byte{0xff})},
		}},
	})
	lh.send(t, msg)
	if lh.reply(t).GetError() == "" {
		t.Fatal("no error reply")
	}
	lh.expectReturned(t)

	got := records()
	if len(got) != 1 {
		t.Fatalf("event records = %v, want one", got)
	}
	want := []any{"sh", "-c", "rm -rf /var/log/audit/" + string([]byte{0x5c}) + "xff"}
	if argv, _ := got[0]["runargv"].([]any); !slices.Equal(argv, want) {
		t.Errorf("runargv = %q, want %q", got[0]["runargv"], want)
	}
}

// TestStoredCommandIsLoggedAsAccepted is the legitimate neighbour of every
// refusal above.
func TestStoredCommandIsLoggedAsAccepted(t *testing.T) {
	configs := map[string]func(*testing.T) *config.Config{
		"local": templatedLocalConfig,
		"relay": func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), false) },
	}
	for mode, cfg := range configs {
		for _, expectIobufs := range []bool{true, false} {
			name := mode + ", event only"
			if expectIobufs {
				name = mode + ", I/O"
			}
			t.Run(name, func(t *testing.T) {
				records := eventRecordsToFile(t)
				conn, peer := net.Pipe()
				t.Cleanup(func() { _, _ = conn.Close(), peer.Close() })
				// The relay session's context is cancelled with the test, so
				// its flusher stops.
				h := NewHandlerWithContext(t.Context(), conn, cfg(t), nil)

				resp, err := h.processMessage(acceptFrom("alice", expectIobufs))
				if err != nil || resp.GetError() != "" {
					t.Fatalf("reply %v, err %v", resp, err)
				}
				t.Cleanup(func() {
					if err := h.session.Close(); err != nil {
						t.Errorf("Close: %v", err)
					}
				})

				got := records()
				if len(got) != 1 || got[0]["event"] != "accept" || got[0]["reason"] != nil {
					t.Fatalf("event records = %v, want one accept", got)
				}
				if got[0]["tsid"] == nil || got[0]["tsid"] == "" {
					t.Error("accept record names no session")
				}
			})
		}
	}
}

// TestRefusedSubCommandNamesItsSession covers an accept answered with an error
// inside a stored session: the alert carries that session's log ID.
func TestRefusedSubCommandNamesItsSession(t *testing.T) {
	// The first accept starts the session; the store then fails.
	failsLater := func(h *Handler) {
		calls := 0
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return &mockSessionHandler{t: t, HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
				if calls++; calls > 1 {
					return nil, errors.New("disk on fire")
				}
				return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}}, nil
			}}, nil
		}
	}
	for name, sub := range map[string]struct {
		replace map[string]string
		cause   string
		accepts int
	}{
		"store fails":      {map[string]string{"command": "/bin/id"}, "disk on fire", 1},
		"field over bound": {map[string]string{"command": "/bin/id", "runuser": strings.Repeat("r", protocol.LoginNameMax+1)}, "runuser is 256 bytes", 0},
	} {
		t.Run(name, func(t *testing.T) {
			records := eventRecordsToFile(t)
			lh := startHandler(t, templatedLocalConfig(t), failsLater)

			lh.send(t, acceptFrom("alice", true))
			if lh.reply(t).GetLogId() == "" {
				t.Fatal("no log_id reply")
			}
			lh.send(t, acceptWith(true, sub.replace))
			if lh.reply(t).GetError() == "" {
				t.Fatal("no error reply to the sub-command")
			}
			lh.expectReturned(t)

			// A sub-command is logged as accepted before it is stored, so
			// that record is there too unless the message itself was refused.
			var alerts []map[string]any
			subAccepts := 0
			for _, record := range records() {
				switch {
				case record["event"] == "alert":
					alerts = append(alerts, record)
				case record["event"] == "accept" && record["command"] == "/bin/id":
					subAccepts++
				}
			}
			if subAccepts != sub.accepts {
				t.Errorf("sub-command accept records = %d, want %d", subAccepts, sub.accepts)
			}
			if len(alerts) != 1 {
				t.Fatalf("alerts = %v, want one", alerts)
			}
			reason, _ := alerts[0]["reason"].(string)
			if alerts[0]["command"] != "/bin/id" || !strings.Contains(reason, sub.cause) {
				t.Errorf("alert = %v, want command /bin/id and cause %q", alerts[0], sub.cause)
			}
			if alerts[0]["tsid"] == nil || alerts[0]["tsid"] == "" {
				t.Error("alert does not name the session it was refused in")
			}
		})
	}
}
