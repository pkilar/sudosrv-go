package connection

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	pb "sudosrv/pkg/sudosrv_proto"
)

func identifiedAccept() *pb.ClientMessage {
	return acceptOf(&pb.TimeSpec{TvSec: 100}, true, []*pb.InfoMessage{
		strInfo("submituser", "alice"), strInfo("submithost", "web1"),
		strInfo("runuser", "operator"), strInfo("rungroup", "wheel"),
		strInfo("command", "/usr/bin/vi"), strInfo("ttyname", "/dev/pts/7"),
		strInfo("runcwd", "/srv"), strInfo("runchroot", "/jail"),
		listInfo("runargv", "vi", "-R", "/etc/shadow"),
		listInfo("runenv", "TERM=xterm"), listInfo("submitenv", "LANG=C"),
	})
}

// eventObjects returns the JSON event records without what differs between two
// runs of the same session.
func eventObjects(t *testing.T, lines []string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range lines {
		start := strings.Index(line, "{")
		if start < 0 {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line[start:]), &e); err != nil {
			t.Fatalf("Unmarshal %q: %v", line, err)
		}
		delete(e, "timestamp")
		delete(e, "tsid")
		events = append(events, e)
	}
	return events
}

// interrupt opens a session, records one byte of it and drops the connection.
func interrupt(t *testing.T, cfg *config.Config, accept *pb.ClientMessage) string {
	t.Helper()
	lh := startHandler(t, cfg, nil)
	lh.send(t, accept)
	logID := lh.reply(t).GetLogId()
	lh.send(t, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "x"))
	if err := lh.conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lh.expectReturned(t)
	return logID
}

func resume(t *testing.T, cfg *config.Config, logID string) *liveHandler {
	t.Helper()
	lh := startHandler(t, cfg, nil)
	lh.send(t, restartFrom(logID, 1))
	if cfg.Server.Mode == "local" {
		lh.reply(t) // log_id
	}
	return lh
}

func TestEventsOfAResumedSessionKeepItsIdentity(t *testing.T) {
	later := func() []*pb.ClientMessage {
		return []*pb.ClientMessage{
			acceptAt(103, 0, "/bin/sub", false), rejectAt(104, "/bin/no"), inSessionAlert(),
			alertOf(at, "bare", nil), exitWith(3),
		}
	}
	bothModes(t, func(t *testing.T, cfg *config.Config) {
		read := eventLogAs(t, eventlog.FormatJSON)
		talk(t, cfg, identifiedAccept(), later()...)
		uninterrupted := eventObjects(t, read())[1:] // without the opening accept

		logID := interrupt(t, cfg, identifiedAccept())
		// Resumed twice: what the second restart reads has been through one.
		first := resume(t, cfg, logID)
		if err := first.conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		first.expectReturned(t)
		read = eventLogAs(t, eventlog.FormatJSON)
		finish(t, resume(t, cfg, logID), later()...)
		resumed := eventObjects(t, read())

		if len(resumed) != len(uninterrupted) {
			t.Fatalf("got %d events after the restart, want %d: %v", len(resumed), len(uninterrupted), resumed)
		}
		for i := range resumed {
			if !maps.EqualFunc(resumed[i], uninterrupted[i], func(a, b any) bool {
				x, errX := json.Marshal(a)
				y, errY := json.Marshal(b)
				return errX == nil && errY == nil && string(x) == string(y)
			}) {
				t.Errorf("event %d after restart:\n got %v\nwant %v", i, resumed[i], uninterrupted[i])
			}
		}
	})
}

// editLogJSON rewrites the log.json of the only session below dir.
func editLogJSON(t *testing.T, dir string, edit func(map[string]any)) {
	t.Helper()
	for path, content := range storedFiles(t, dir) {
		if filepath.Base(path) != "log.json" {
			continue
		}
		var meta map[string]any
		if err := json.Unmarshal([]byte(content), &meta); err != nil {
			t.Fatalf("decode log.json: %v", err)
		}
		edit(meta)
		data, err := json.Marshal(meta)
		if err != nil {
			t.Fatalf("encode log.json: %v", err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write log.json: %v", err)
		}
		return
	}
	t.Fatalf("no log.json below %s", dir)
}

func TestExitOfAResumedSessionWithUnreadableIdentityIsMarked(t *testing.T) {
	tests := map[string]func(map[string]any){
		"no submituser":     func(m map[string]any) { delete(m, "submituser") },
		"command is a list": func(m map[string]any) { m["command"] = []string{"/bin/sh"} },
		"no submit_time":    func(m map[string]any) { delete(m, "submit_time") },
		"bad submit_time":   func(m map[string]any) { m["submit_time"] = "yesterday" },
	}
	for name, damage := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := templatedLocalConfig(t)
			logID := interrupt(t, cfg, identifiedAccept())
			editLogJSON(t, cfg.LocalStorage.LogDirectory, damage)

			read := eventLogAs(t, eventlog.FormatJSON)
			finish(t, resume(t, cfg, logID), exitWith(4))

			events := decodeEvents(t, read())
			if len(events) != 1 {
				t.Fatalf("got events %+v, want the exit", events)
			}
			if e := events[0]; e.Event != "exit" || e.ExitValue != "4" || e.TSID != logID || e.Reason != incompleteEventReason {
				t.Errorf("exit = %+v, want it marked incomplete", e)
			}
		})
	}
}

type unreadableSession struct{ mockSessionHandler }

func (*unreadableSession) OpeningAccept() (*pb.AcceptMessage, error) {
	return nil, errors.New("journal unreadable")
}

func TestExitIsStillWrittenWhenTheSessionCannotSayWhatItWas(t *testing.T) {
	sessions := map[string]func() SessionHandler{
		"reading fails": func() SessionHandler {
			return &unreadableSession{mockSessionHandler{t: t}}
		},
		"no accessor": func() SessionHandler { return &mockSessionHandler{t: t} },
	}
	for name, session := range sessions {
		t.Run(name, func(t *testing.T) {
			read := eventLogAs(t, eventlog.FormatSudo)
			h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, &config.Config{}, nil)
			h.session, h.logID = session(), "resumed-id"
			h.recallAccept()
			h.emitSessionEvent(exitWith(0))

			lines := read()
			if len(lines) != 1 || !strings.Contains(lines[0], incompleteEventReason) || !strings.Contains(lines[0], "TSID=resumed-id") {
				t.Errorf("event log = %q, want one marked exit", lines)
			}
		})
	}
}
