// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/invalid_utf8_test.go

//go:build unix

package storage

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
	"uuid"

	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
)

// badStrings are the shapes of invalid UTF-8, each with the text it is recorded
// as.
var badStrings = []struct{ name, raw, stored string }{
	{"lone high byte", "a\xffb", `a\xffb`},
	{"truncated sequence", "a\xe2\x82", `a\xe2\x82`},
	{"overlong encoding", "a\xc0\xafb", `a\xc0\xafb`},
	{"surrogate encoding", "a\xed\xa0\x80b", `a\xed\xa0\x80b`},
	{"continuation byte after valid text", "é\x80é", `é\x80é`},
}

// replacementRune is what a decoder puts where it cannot say which byte was
// there.
const replacementRune = string(utf8.RuneError)

// jsonReplacement is how encoding/json spells replacementRune for a byte it
// could not encode.
const jsonReplacement = "\x5cufffd"

func strListMsg(key string, values ...string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: values},
	}}
}

// badAccept is an AcceptMessage with raw in every kind of client string.
func badAccept(raw string) *pb.AcceptMessage {
	accept := createTestAcceptMessage()
	accept.InfoMsgs = []*pb.InfoMessage{
		strInfoMsg("submituser", "user"+raw),
		strInfoMsg("submithost", "host"+raw),
		strInfoMsg("submitcwd", "/sub/"+raw),
		strInfoMsg("command", "/bin/ls"),
		strListMsg("runargv", "ls", "file-"+raw, "last"),
		strInfoMsg("runuser", "run"+raw),
		strInfoMsg("rungroup", "grp"+raw),
		strInfoMsg("runcwd", "/run/"+raw),
		strInfoMsg("ttyname", "/dev/pts/"+raw),
		strListMsg("runenv", "A="+raw, "B=2"),
		strListMsg("submitenv", "C="+raw),
		strInfoMsg("key"+raw, "under a bad key"),
	}
	return accept
}

// badAcceptStored is what log.json holds for badAccept.
func badAcceptStored(stored string) map[string]any {
	return map[string]any{
		"submituser":   "user" + stored,
		"submithost":   "host" + stored,
		"submitcwd":    "/sub/" + stored,
		"command":      "/bin/ls",
		"runargv":      []any{"ls", "file-" + stored, "last"},
		"runuser":      "run" + stored,
		"rungroup":     "grp" + stored,
		"runcwd":       "/run/" + stored,
		"ttyname":      "/dev/pts/" + stored,
		"runenv":       []any{"A=" + stored, "B=2"},
		"submitenv":    []any{"C=" + stored},
		"key" + stored: "under a bad key",
	}
}

// readValidUTF8 reads a session file that must be text.
func readValidUTF8(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.Valid(data) {
		t.Errorf("%s holds raw invalid bytes: %q", name, data)
	}
	if strings.Contains(string(data), jsonReplacement) || strings.Contains(string(data), replacementRune) {
		t.Errorf("%s holds a replacement character: %q", name, data)
	}
	return string(data)
}

func assertLogJSONHolds(t *testing.T, dir string, want map[string]any) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal([]byte(readValidUTF8(t, dir, fileLogJSON)), &got); err != nil {
		t.Fatalf("log.json is not JSON: %v", err)
	}
	for key, value := range want {
		g, err1 := json.Marshal(got[key])
		w, err2 := json.Marshal(value)
		if err1 != nil || err2 != nil || string(g) != string(w) {
			t.Errorf("log.json %q = %s, want %s", key, g, w)
		}
	}
}

func TestInvalidUTF8IsStoredAsVisibleEscapes(t *testing.T) {
	for _, bad := range badStrings {
		t.Run("I/O session/"+bad.name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := startSession(t, cfg, badAccept(bad.raw))
			send(t, s, outputMsg("shown"))
			send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
				Signal: "KILL", DumpedCore: true,
			}}})
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			want := badAcceptStored(bad.stored)
			want["signal"] = "KILL"
			assertLogJSONHolds(t, s.sessionDir, want)
			assertSudoReadableLogJSON(t, s.sessionDir)
			assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "shown")
		})
		t.Run("event-only session/"+bad.name, func(t *testing.T) {
			s, err := NewEventSession(uuid.NewV4(), badAccept(bad.raw), eventTestConfig(t))
			if err != nil {
				t.Fatalf("NewEventSession: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			assertLogJSONHolds(t, s.sessionDir, badAcceptStored(bad.stored))
		})
	}
}

func TestInvalidUTF8InEventsIsStoredAsVisibleEscapes(t *testing.T) {
	for _, bad := range badStrings {
		for kind, start := range sidecarSessions() {
			t.Run(kind+"/"+bad.name, func(t *testing.T) {
				s, _, dir := start(t)
				info := []*pb.InfoMessage{
					strInfoMsg("command", "/bin/"+bad.raw),
					strListMsg("runargv", "x", bad.raw),
					strInfoMsg("k"+bad.raw, "v"),
				}
				send(t, s, alertClientMsg("alert "+bad.raw, identified(info...)...))
				send(t, s, subAcceptMsg(info...))
				send(t, s, subRejectMsg("reject "+bad.raw, info...))

				readValidUTF8(t, dir, fileEvents)
				records := readEvents(t, dir, "")
				if len(records) != 3 {
					t.Fatalf("got %d records, want 3: %v", len(records), records)
				}
				if got, want := records[0]["reason"], "alert "+bad.stored; got != want {
					t.Errorf("alert reason = %q, want %q", got, want)
				}
				if got, want := records[2]["reason"], "reject "+bad.stored; got != want {
					t.Errorf("reject reason = %q, want %q", got, want)
				}
				// An alert keeps its info messages apart from its own fields.
				alertInfo, ok := records[0]["info"].(map[string]any)
				if !ok {
					t.Fatalf("alert record has no info: %v", records[0])
				}
				for _, record := range []map[string]any{alertInfo, records[1], records[2]} {
					if got, want := record["command"], "/bin/"+bad.stored; got != want {
						t.Errorf("command = %q, want %q", got, want)
					}
					argv, ok := record["runargv"].([]any)
					if !ok || len(argv) != 2 || argv[1] != bad.stored {
						t.Errorf("runargv = %q, want [x %q]", record["runargv"], bad.stored)
					}
					if got := record["k"+bad.stored]; got != "v" {
						t.Errorf("value under the bad key = %v, want v", got)
					}
				}
			})
		}
	}
}

func TestInvalidUTF8InTheLogSummaryIsWrittenInOctal(t *testing.T) {
	s := startSession(t, eventTestConfig(t), badAccept("\xff\xc0"))
	got := readValidUTF8(t, s.sessionDir, fileLog)
	_, rest, _ := strings.Cut(got, ":")
	want := "user#377#300:run#377#300:grp#377#300:/dev/pts/#377#300:24:80\n" +
		"/sub/#377#300\n" +
		"/bin/ls file-#377#300 last\n"
	if rest != want {
		t.Errorf("log after the timestamp = %q, want %q", rest, want)
	}
}

// A restart reads log.json back and writes it again, which must neither escape
// the escapes a second time nor let raw bytes in from the messages after it.
func TestRestartKeepsTheEscapesAsTheyWere(t *testing.T) {
	cfg := eventTestConfig(t)
	s := startSession(t, cfg, badAccept("\xff"))
	send(t, s, outputMsg("x"))
	resumed := restartAfter(t, cfg, s)
	send(t, resumed, alertClientMsg("after \xfe"))
	send(t, resumed, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
		Signal: "KILL",
	}}})

	want := badAcceptStored(`\xff`)
	want["signal"] = "KILL"
	assertLogJSONHolds(t, resumed.sessionDir, want)
	readValidUTF8(t, resumed.sessionDir, fileEvents)
	if got := readEvents(t, resumed.sessionDir, eventAlert); len(got) != 1 || got[0]["reason"] != `after \xfe` {
		t.Errorf("events = %v", got)
	}
}

// An overlong encoding of ".." is not ".." to the kernel, and stays a name.
func TestOverlongDotsInAPathValueStayInsideTheRoot(t *testing.T) {
	const dots = "\xc0\xae\xc0\xae"
	cfg := templatedConfig(t, "%{user}")
	accept := createTestAcceptMessage()
	accept.InfoMsgs[0] = strInfoMsg("submituser", dots)
	s := startSession(t, cfg, accept)
	rel, err := filepath.Rel(cfg.LogDirectory, s.sessionDir)
	if err != nil {
		t.Fatal(err)
	}
	if component, _, _ := strings.Cut(rel, "/"); component != dots {
		t.Errorf("path component = %q, want %q", component, dots)
	}
}

// A key holding an invalid byte and a key spelled like its escape are two
// fields, and both must be kept.
func TestEscapedKeyDoesNotReplaceAKeyThatReadsTheSame(t *testing.T) {
	accept := createTestAcceptMessage()
	accept.InfoMsgs = append(accept.InfoMsgs,
		strInfoMsg("k\xff", "raw byte"),
		strInfoMsg(`k\xff`, "literal text"),
	)
	s := startSession(t, eventTestConfig(t), accept)
	got := readValidUTF8(t, s.sessionDir, fileLogJSON)
	for _, value := range []string{"raw byte", "literal text"} {
		if !strings.Contains(got, value) {
			t.Errorf("log.json dropped the field holding %q: %s", value, got)
		}
	}
}

func TestValidTextIsStoredUnchanged(t *testing.T) {
	const text = `héllo 密码 \xff \ "quoted" ` + replacementRune
	accept := createTestAcceptMessage()
	accept.InfoMsgs = append(accept.InfoMsgs, strInfoMsg("note", text), strListMsg("runenv"))
	s := startSession(t, eventTestConfig(t), accept)
	send(t, s, alertClientMsg(text))

	var meta map[string]any
	data, err := os.ReadFile(filepath.Join(s.sessionDir, fileLogJSON))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if meta["note"] != text {
		t.Errorf("note = %q, want %q", meta["note"], text)
	}
	if env, ok := meta["runenv"].([]any); !ok || len(env) != 0 {
		t.Errorf("runenv = %#v, want an empty array", meta["runenv"])
	}
	if got := readEvents(t, s.sessionDir, eventAlert); len(got) != 1 || got[0]["reason"] != text {
		t.Errorf("events = %v", got)
	}
}

// templatedConfig builds session paths from client strings.
func templatedConfig(t *testing.T, iologDir string) *config.LocalStorageConfig {
	t.Helper()
	cfg := eventTestConfig(t)
	cfg.IologDir = cfg.LogDirectory + "/" + iologDir
	cfg.IologFile = "%{seq}"
	return cfg
}

// Client bytes go into path components as they are, as in C: distinct values
// stay distinct and the session stays inside the log root.
func TestClientBytesInTheSessionPathStayDistinctAndInsideTheRoot(t *testing.T) {
	raws := []string{"\xff", "\xfe", "\xc0\xaf", "\xed\xa0\x80", "\xe2\x82"}
	for _, escape := range []string{"user", "runuser", "hostname", "command"} {
		t.Run(escape, func(t *testing.T) {
			cfg := templatedConfig(t, "%{"+escape+"}")
			var names []string
			for _, raw := range raws {
				accept := createTestAcceptMessage()
				for _, info := range accept.InfoMsgs {
					switch info.GetKey() {
					case "submituser", "runuser", "submithost":
						info.Value = &pb.InfoMessage_Strval{Strval: "n" + raw}
					case "command":
						info.Value = &pb.InfoMessage_Strval{Strval: "/bin/n" + raw}
					}
				}
				s := startSession(t, cfg, accept)
				send(t, s, outputMsg("x"))
				rel, err := filepath.Rel(cfg.LogDirectory, s.sessionDir)
				if err != nil || !filepath.IsLocal(rel) {
					t.Fatalf("session directory %q is not inside %q", s.sessionDir, cfg.LogDirectory)
				}
				component, _, _ := strings.Cut(rel, "/")
				if component != "n"+raw {
					t.Errorf("path component = %q, want %q", component, "n"+raw)
				}
				names = append(names, component)

				// The log_id still leads back to the session.
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				resumed, err := NewRestartSession(t.Context(), restartAtOneNanosecond(s.LogID()), cfg)
				if err != nil {
					t.Fatalf("restart: %v", err)
				}
				t.Cleanup(func() { _ = resumed.Close() })
				if resumed.sessionDir != s.sessionDir {
					t.Errorf("restart opened %q, want %q", resumed.sessionDir, s.sessionDir)
				}
			}
			slices.Sort(names)
			if got := len(slices.Compact(names)); got != len(raws) {
				t.Errorf("%d distinct directories for %d distinct values", got, len(raws))
			}
		})
	}
}

func TestSudoreplayListsASessionWithClientBytesInItsPath(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	cfg := templatedConfig(t, "%{user}")
	accept := createTestAcceptMessage()
	accept.InfoMsgs[0] = strInfoMsg("submituser", "n\xff\xc0")
	s := startSession(t, cfg, accept)
	send(t, s, outputMsg("shown"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	listed, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(listed), "COMMAND=/bin/ls") {
		t.Errorf("sudoreplay -l: err=%v output=%q", err, listed)
	}
	assertSudoreplayReads(t, cfg.LogDirectory, s.sessionDir, "shown")
}

// No file name can hold a NUL. C's strings end at one, so it has no rule to
// follow; refusing the session would leave the command unlogged.
func TestNULInAPathValueDoesNotRefuseTheSession(t *testing.T) {
	cfg := templatedConfig(t, "%{user}")
	accept := createTestAcceptMessage()
	accept.InfoMsgs[0] = strInfoMsg("submituser", "a\x00b")
	s := startSession(t, cfg, accept)
	rel, err := filepath.Rel(cfg.LogDirectory, s.sessionDir)
	if err != nil {
		t.Fatal(err)
	}
	if component, _, _ := strings.Cut(rel, "/"); component != "a_b" {
		t.Errorf("path component = %q, want %q", component, "a_b")
	}
	assertLogJSONHolds(t, s.sessionDir, map[string]any{"submituser": "a\x00b"})
}

func TestPasswordIsMaskedAmongInvalidBytes(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.PasswordFilter = true
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, outputMsg("\xff\xe2\x82 Password: \xc0"))
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvNsec: 1}, Data: []byte("se\xffcr\xc0et\n"),
	}}})

	got, err := os.ReadFile(filepath.Join(s.sessionDir, "ttyin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "********\n" {
		t.Errorf("ttyin = %q, want the password masked byte for byte", got)
	}
}
