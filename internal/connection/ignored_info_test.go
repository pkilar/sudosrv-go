// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/ignored_info_test.go
package connection

import (
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"uuid"

	"google.golang.org/protobuf/proto"

	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"
)

func unsetInfo(key string) *pb.InfoMessage { return &pb.InfoMessage{Key: key} }

// legacyInfo is what sudo_sendlog 1.9.17p2 sends for a log that names no source
// or terminal, and for one so old that it has no terminal size.
func legacyInfo(lines, columns int64) []*pb.InfoMessage {
	return []*pb.InfoMessage{
		numInfo("columns", columns), strInfo("command", "/bin/ls"), numInfo("lines", lines),
		listInfo("runargv", "/bin/ls"), strInfo("runuser", "root"), unsetInfo("source"),
		strInfo("submitcwd", "/home/alice"), strInfo("submithost", "h1"),
		strInfo("submituser", "alice"), unsetInfo("ttyname"),
	}
}

// ignoredEntryCases maps a name to an info list holding entries that no record
// takes, and the members log.json must then hold. A nil member must be absent.
func ignoredEntryCases() map[string]struct {
	info []*pb.InfoMessage
	want map[string]any
} {
	type c = struct {
		info []*pb.InfoMessage
		want map[string]any
	}
	defaults := map[string]any{"lines": 24.0, "columns": 80.0}
	return map[string]c{
		"source and ttyname unset": {legacyInfo(24, 80), map[string]any{"source": nil, "ttyname": "unknown"}},
		"terminal size zero":       {legacyInfo(0, 0), defaults},
		"terminal size negative":   {legacyInfo(-1, math.MinInt64), defaults},
		"terminal size too large":  {legacyInfo(math.MaxInt32+1, math.MaxInt64), defaults},
		"terminal size as text":    {validInfo(strInfo("lines", "x"), strInfo("columns", "wide")), defaults},
		"runuid as text":           {validInfo(strInfo("runuid", "0")), map[string]any{"runuid": nil}},
		"runuid of no one":         {validInfo(numInfo("runuid", math.MaxUint32)), map[string]any{"runuid": nil}},
		"runuid negative":          {validInfo(numInfo("runuid", -1)), map[string]any{"runuid": nil}},
		"rungid too large":         {validInfo(numInfo("rungid", math.MaxInt64)), map[string]any{"rungid": nil}},
		"runenv as a number":       {validInfo(numInfo("runenv", 1)), map[string]any{"runenv": nil}},
		"runchroot as a list":      {validInfo(listInfo("runchroot", "/x")), map[string]any{"runchroot": nil}},
		"unknown key unset":        {validInfo(unsetInfo("logsh_session")), map[string]any{"logsh_session": nil}},
	}
}

func requireMembers(t *testing.T, record []byte, want map[string]any) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(record, &got); err != nil {
		t.Fatalf("log.json: %v: %q", err, record)
	}
	for key, value := range want {
		member, present := got[key]
		switch {
		case value == nil && present:
			t.Errorf("log.json %s = %v, want it absent", key, member)
		case value != nil && !reflect.DeepEqual(member, value):
			t.Errorf("log.json %s = %#v, want %#v", key, member, value)
		}
	}
}

// oneRecord returns the path of the only log.json below dir.
func oneRecord(t *testing.T, dir string) string {
	t.Helper()
	var found []string
	for path := range storedFiles(t, dir) {
		if filepath.Base(path) == "log.json" {
			found = append(found, path)
		}
	}
	if len(found) != 1 {
		t.Fatalf("log.json files = %q, want one", found)
	}
	return found[0]
}

// requireListed asserts that sudoreplay lists the record at path. It lists only
// directories holding a "log" file, which an event-only session and a reject
// record do not, so their log.json is shown to it beside an empty one.
func requireListed(t *testing.T, path string) {
	t.Helper()
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Log("sudoreplay is not installed: the listing was not checked")
		return
	}
	record, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log.json: %v", err)
	}
	dir := t.TempDir()
	session := filepath.Join(dir, "session")
	if err := os.Mkdir(session, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	for name, content := range map[string][]byte{"log.json": record, "log": nil} {
		if err := os.WriteFile(filepath.Join(session, name), content, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	out, err := exec.CommandContext(t.Context(), sudoreplay, "-d", dir, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "COMMAND=") {
		t.Errorf("sudoreplay -l: %v, output %q, want the record listed", err, out)
	}
}

// As sudo_logsrvd does, the message is taken and the entry left out, so that
// the record says what it would have said had the client not sent it.
func TestIgnoredInfoEntriesAreStoredAsAbsent(t *testing.T) {
	for name, tc := range ignoredEntryCases() {
		for kind, msg := range map[string]*pb.ClientMessage{
			"io":     acceptOf(at, true, tc.info),
			"event":  acceptOf(at, false, tc.info),
			"reject": rejectOf(at, "no", tc.info),
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				lh := startHandler(t, validationConfig(t, "local", dir), nil)
				lh.send(t, proto.CloneOf(msg))
				if kind == "io" {
					if reply := lh.reply(t); reply.GetLogId() == "" {
						t.Fatalf("accept: reply = %v, want a log_id", reply)
					}
				}
				// Neither an event-only session nor a reject is answered.
				if kind != "reject" {
					lh.send(t, exitOf(0, ""))
				}
				if kind == "io" {
					if reply := lh.reply(t); reply.GetCommitPoint() == nil {
						t.Fatalf("exit: reply = %v, want a commit point", reply)
					}
				}
				lh.expectClosed(t)
				lh.expectReturned(t)
				record, err := os.ReadFile(oneRecord(t, dir))
				if err != nil {
					t.Fatalf("read log.json: %v", err)
				}
				want := tc.want
				// Only a session with I/O has a terminal to give a size to.
				if kind != "io" && want["lines"] != nil {
					want = map[string]any{"lines": nil, "columns": nil}
				}
				if kind != "io" && want["ttyname"] != nil {
					want = map[string]any{"source": nil, "ttyname": nil}
				}
				requireMembers(t, record, want)
				requireListed(t, oneRecord(t, dir))
			})
		}
	}
}

// A relay gives the verdict a local server gives, and journals the entries it
// would not record itself: what becomes of them is the upstream's decision.
func TestRelayJournalsIgnoredInfoEntriesAsSent(t *testing.T) {
	for name, tc := range ignoredEntryCases() {
		t.Run(name, func(t *testing.T) {
			sent := rejectOf(at, "no", tc.info)
			cache := t.TempDir()
			cfg := relayRecordConfig(deadUpstream(t), cache)
			if _, err := relay.ForwardRecord(t.Context(), uuid.NewV4(), proto.CloneOf(sent), &cfg.Relay); err != nil {
				t.Fatalf("ForwardRecord: %v", err)
			}
			journalled := journalled(t, cache)
			if len(journalled) == 0 || !proto.Equal(journalled[len(journalled)-1], sent) {
				t.Errorf("journal holds %v, want the message as sent: %v", journalled, sent)
			}
		})
	}
}

// The messages inside a running session are recorded in events.jsonl, which
// takes no more of them than log.json takes of the accept that opened it.
func TestIgnoredInfoEntriesOfASubCommandAreNotRecorded(t *testing.T) {
	subInfo := validInfo(strInfo("runuid", "zero"), numInfo("lines", 0), unsetInfo("source"), strInfo("kept", "yes"))
	dir := t.TempDir()
	lh := startHandler(t, validationConfig(t, "local", dir), nil)
	lh.send(t, acceptOf(at, true, validInfo()))
	if reply := lh.reply(t); reply.GetLogId() == "" {
		t.Fatalf("accept: reply = %v, want a log_id", reply)
	}
	// The pipe is unbuffered: whatever the server answers is read as it comes.
	drained := make(chan []*pb.ServerMessage, 1)
	go func() {
		var replies []*pb.ServerMessage
		for {
			reply, err := lh.client.ReadServerMessage()
			if err != nil {
				drained <- replies
				return
			}
			replies = append(replies, reply)
		}
	}()
	lh.send(t, acceptOf(at, false, subInfo))
	lh.send(t, rejectOf(at, "no", subInfo))
	lh.send(t, alertOf(at, "r", subInfo))
	lh.send(t, exitOf(0, ""))
	for _, reply := range <-drained {
		if reply.GetError() != "" {
			t.Errorf("refused: %v", reply)
		}
	}
	lh.expectReturned(t)

	records := 0
	for path, content := range storedFiles(t, dir) {
		if filepath.Base(path) != "events.jsonl" {
			continue
		}
		for line := range strings.Lines(content) {
			var record map[string]any
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("events.jsonl: %v: %q", err, line)
			}
			// An alert nests its info; the sub-command records are flat.
			if nested, ok := record["info"].(map[string]any); ok {
				record = nested
			}
			records++
			if record["kept"] != "yes" {
				t.Errorf("record lacks what was sent: %q", line)
			}
			for _, key := range []string{"runuid", "lines", "source"} {
				if value, ok := record[key]; ok {
					t.Errorf("record holds %s = %v: %q", key, value, line)
				}
			}
		}
	}
	if records != 3 {
		t.Errorf("events.jsonl records = %d, want 3", records)
	}
}

// A relayed I/O session journals the accept with the entries it would not
// record, so that the upstream decides about them.
func TestRelaySessionJournalsIgnoredInfoEntries(t *testing.T) {
	cache := t.TempDir()
	cfg := relayRecordConfig(deadUpstream(t), cache)
	lh := startHandler(t, cfg, nil)
	lh.send(t, acceptOf(at, true, legacyInfo(0, 0)))
	if reply := lh.reply(t); reply.GetLogId() == "" {
		t.Fatalf("accept: reply = %v, want a log_id", reply)
	}
	lh.send(t, exitOf(0, ""))
	_ = lh.conn.Close()
	lh.expectReturned(t)

	msgs := journalled(t, cache)
	if len(msgs) == 0 || msgs[0].GetAcceptMsg() == nil {
		t.Fatalf("journal holds %v, want the accept first", msgs)
	}
	for _, want := range legacyInfo(0, 0) {
		if !slices.ContainsFunc(msgs[0].GetAcceptMsg().GetInfoMsgs(), func(got *pb.InfoMessage) bool {
			return proto.Equal(got, want)
		}) {
			t.Errorf("journalled accept lacks %v", want)
		}
	}
}

// One warning for a message, naming every key left out of it.
func TestIgnoredInfoEntriesAreWarnedOfOnce(t *testing.T) {
	var mu sync.Mutex
	var logged strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return logged.Write(p)
	}), nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	lh := startHandler(t, validationConfig(t, "local", t.TempDir()), nil)
	lh.send(t, rejectOf(at, "no", legacyInfo(0, 0)))
	lh.expectClosed(t)
	lh.expectReturned(t)

	mu.Lock()
	defer mu.Unlock()
	var warnings []string
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "InfoMessage entries not recorded") {
			warnings = append(warnings, line)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `"level":"WARN"`) ||
		!strings.Contains(warnings[0], `"keys":["columns","lines","source","ttyname"]`) {
		t.Errorf("warnings = %q, want one at WARN naming columns, lines, source and ttyname", warnings)
	}
}
