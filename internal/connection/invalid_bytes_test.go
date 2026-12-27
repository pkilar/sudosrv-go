package connection

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"sudosrv/internal/eventlog"
	pb "sudosrv/pkg/sudosrv_proto"
)

// invalidByteStrings are client strings that are not UTF-8, with the text a
// record has to hold for each. encoding/json would write U+FFFD, which does
// not say which byte was sent.
var invalidByteStrings = map[string]struct{ raw, stored string }{
	"lone high byte":     {"a\xffb", `a\xffb`},
	"truncated sequence": {"a\xe2\x82", `a\xe2\x82`},
	"overlong encoding":  {"a\xc0\xafb", `a\xc0\xafb`},
}

// jsonReplacement is how encoding/json spells the replacement character it puts
// in place of a byte it cannot write.
const jsonReplacement = "\\" + "ufffd"

func infosHolding(s string) []*pb.InfoMessage {
	return []*pb.InfoMessage{
		strInfo("submituser", "user-"+s), strInfo("submithost", "web1"), strInfo("runuser", "root"),
		strInfo("command", "/bin/"+s), listInfo("runargv", "sh", "arg-"+s),
		strInfo("note-"+s, "keyed"),
	}
}

// jsonText fails unless data is one JSON object with no replacement character,
// and returns it decoded.
func jsonText(t *testing.T, data []byte) map[string]any {
	t.Helper()
	if !utf8.Valid(data) {
		t.Errorf("not UTF-8: %q", data)
	}
	if bytes.ContainsRune(data, utf8.RuneError) || bytes.Contains(data, []byte(jsonReplacement)) {
		t.Errorf("holds a replacement character: %s", data)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatalf("Unmarshal %q: %v", data, err)
	}
	return object
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// daemonLog captures the server's own log in the form the daemon writes it.
func daemonLog(t *testing.T) func() []string {
	t.Helper()
	var (
		mu  sync.Mutex
		buf bytes.Buffer
	)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Split(strings.TrimSpace(buf.String()), "\n")
	}
}

// storedReject returns the only reject record below dir.
func storedReject(t *testing.T, dir string) []byte {
	t.Helper()
	var records [][]byte
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "log.json" {
			return err
		}
		data, err := os.ReadFile(path)
		records = append(records, data)
		return err
	})
	if err != nil || len(records) != 1 {
		t.Fatalf("found %d reject records (%v), want one", len(records), err)
	}
	return records[0]
}

// onlyEvent returns the single record the event log holds.
func onlyEvent(t *testing.T, lines []string) map[string]any {
	t.Helper()
	if len(lines) != 1 {
		t.Fatalf("got event lines %q, want one", lines)
	}
	return jsonText(t, []byte(lines[0][strings.Index(lines[0], "{"):]))
}

func TestRejectRecordKeepsBytesThatAreNotUTF8(t *testing.T) {
	for name, tc := range invalidByteStrings {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			events := eventLogAs(t, eventlog.FormatJSON)
			daemon := daemonLog(t)
			lh := startHandler(t, validationConfig(t, "local", dir), nil)
			lh.send(t, rejectOf(at, "no-"+tc.raw, infosHolding(tc.raw)))
			lh.expectClosed(t)
			lh.expectReturned(t)

			record := jsonText(t, storedReject(t, dir))
			for field, want := range map[string]any{
				"reason":            "no-" + tc.stored,
				"submituser":        "user-" + tc.stored,
				"command":           "/bin/" + tc.stored,
				"note-" + tc.stored: "keyed",
			} {
				if record[field] != want {
					t.Errorf("%s = %q, want %q", field, record[field], want)
				}
			}
			if argv, ok := record["runargv"].([]any); !ok || len(argv) != 2 || argv[1] != "arg-"+tc.stored {
				t.Errorf("runargv = %q, want the second argument %q", record["runargv"], "arg-"+tc.stored)
			}

			if e := onlyEvent(t, events()); e["reason"] != "no-"+tc.stored {
				t.Errorf("event reason = %q, want %q", e["reason"], "no-"+tc.stored)
			}
			for _, line := range daemon() {
				jsonText(t, []byte(line))
			}
		})
	}
}

func TestAlertBeforeASessionKeepsBytesThatAreNotUTF8(t *testing.T) {
	for name, tc := range invalidByteStrings {
		t.Run(name, func(t *testing.T) {
			events := eventLogAs(t, eventlog.FormatJSON)
			daemon := daemonLog(t)
			lh := startHandler(t, validationConfig(t, "local", t.TempDir()), nil)
			lh.send(t, alertOf(at, "why-"+tc.raw, infosHolding(tc.raw)))
			lh.expectClosed(t)
			lh.expectReturned(t)

			e := onlyEvent(t, events())
			if e["reason"] != "why-"+tc.stored || e["submituser"] != "user-"+tc.stored {
				t.Errorf("event = %v, want reason why-%s from user-%s", e, tc.stored, tc.stored)
			}
			var alerted bool
			for _, line := range daemon() {
				object := jsonText(t, []byte(line))
				alerted = alerted || object["reason"] == "why-"+tc.stored
			}
			if !alerted {
				t.Errorf("daemon log %q does not give the reason as sent", daemon())
			}
		})
	}
}

// ClientHello and RestartMessage strings reach only the daemon's log.
func TestDaemonLogKeepsBytesThatAreNotUTF8(t *testing.T) {
	const raw, stored = "a\xffb", `a\xffb`
	tests := map[string]struct {
		msg *pb.ClientMessage
		key string
	}{
		"client id": {&pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: raw}}}, "client_id"},
		"log id":    {restartFrom(raw, 1), "log_id"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			daemon := daemonLog(t)
			lh := startHandler(t, validationConfig(t, "local", t.TempDir()), nil)
			lh.send(t, tc.msg)
			lh.reply(t)
			if err := lh.conn.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			lh.expectReturned(t)

			var found bool
			for _, line := range daemon() {
				object := jsonText(t, []byte(line))
				found = found || object[tc.key] == stored
			}
			if !found {
				t.Errorf("daemon log %q has no %s %q", daemon(), tc.key, stored)
			}
		})
	}
}

// The relay forwards what the client sent; only text made from it is escaped.
func TestRelayJournalHoldsARejectAsSent(t *testing.T) {
	dir := t.TempDir()
	lh := startHandler(t, validationConfig(t, "relay", dir), nil)
	lh.send(t, rejectOf(at, "a\xffb", infosHolding("a\xffb")))
	lh.expectClosed(t)
	lh.expectReturned(t)

	records := journalled(t, dir)
	if len(records) != 1 || records[0].GetRejectMsg().GetReason() != "a\xffb" {
		t.Errorf("journal = %v, want the reject with its bytes", records)
	}
}
