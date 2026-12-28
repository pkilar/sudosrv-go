// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/eventlog"
	pb "sudosrv/pkg/sudosrv_proto"
)

// eventLogAs is eventLogToFile with a choice of format; it returns the lines.
func eventLogAs(t *testing.T, format string) func() []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.log")
	if err := eventlog.Global.Configure(eventlog.Settings{
		Type: eventlog.TypeLogfile, Format: format, FilePath: path, LogExit: true, FileMode: 0o600,
	}); err != nil {
		t.Fatalf("configure event log: %v", err)
	}
	t.Cleanup(func() { _ = eventlog.Global.Close() })
	return func() []string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read event log: %v", err)
		}
		return slices.Collect(strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n"))
	}
}

func strInfo(key, value string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: value}}
}

func listInfo(key string, values ...string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: values},
	}}
}

func commandInfo() []*pb.InfoMessage {
	return []*pb.InfoMessage{
		strInfo("submituser", "alice"), strInfo("submithost", "web01"),
		strInfo("runuser", "root"), strInfo("command", "/bin/rm"),
		listInfo("runargv", "rm", "-rf", "/var/log/audit\nDec 27 00:00:00 : root : COMMAND=/bin/true"),
		listInfo("runenv", "HOME=/root"), listInfo("submitenv", "SHELL=/bin/sh"),
	}
}

// emitAll drives one connection through an accept and its exit, and a reject
// and an alert through connections of their own.
func emitAll(t *testing.T, info []*pb.InfoMessage) {
	t.Helper()
	h, done := newEventTestHandler(t)
	t.Cleanup(done)
	if _, err := h.handleAccept(&pb.AcceptMessage{SubmitTime: &pb.TimeSpec{TvSec: 1}, ExpectIobufs: true, InfoMsgs: info}); err != nil {
		t.Fatalf("handleAccept: %v", err)
	}
	if _, err := h.processMessage(&pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: 3}}}); err != nil {
		t.Fatalf("exit: %v", err)
	}
	for _, msg := range []*pb.ClientMessage{
		{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{SubmitTime: &pb.TimeSpec{TvSec: 1}, Reason: "denied", InfoMsgs: info}}},
		{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{AlertTime: &pb.TimeSpec{TvSec: 1}, Reason: "alerted", InfoMsgs: info}}},
	} {
		other, closeOther := newEventTestHandler(t)
		t.Cleanup(closeOther)
		if _, err := other.processMessage(msg); err != nil {
			t.Fatalf("processMessage(%T): %v", msg.Type, err)
		}
	}
}

func TestEveryEventCarriesTheCommandArguments(t *testing.T) {
	const command = `COMMAND=/bin/rm -rf '/var/log/audit#012Dec 27 00:00:00 : root : COMMAND=/bin/true'`
	read := eventLogAs(t, eventlog.FormatSudo)
	emitAll(t, commandInfo())

	lines := read()
	if len(lines) != 4 { // accept, exit, reject, alert
		t.Fatalf("got %d lines, want 4: %q", len(lines), lines)
	}
	for _, line := range lines {
		if !strings.HasSuffix(line, " ; "+command) {
			t.Errorf("line does not end with the full command: %q", line)
		}
		if strings.Contains(line, "HOME=/root") || strings.Contains(line, "SHELL=/bin/sh") {
			t.Errorf("environment in a sudo-format line: %q", line)
		}
	}
}

func TestEveryJSONEventCarriesArgumentAndEnvironmentLists(t *testing.T) {
	read := eventLogAs(t, eventlog.FormatJSON)
	emitAll(t, commandInfo())

	var kinds []string
	for _, line := range read() {
		_, object, _ := strings.Cut(line, " : alice : ")
		var event struct {
			Event     string   `json:"event"`
			Command   string   `json:"command"`
			RunArgv   []string `json:"runargv"`
			RunEnv    []string `json:"runenv"`
			SubmitEnv []string `json:"submitenv"`
		}
		if err := json.Unmarshal([]byte(object), &event); err != nil {
			t.Fatalf("Unmarshal %q: %v", line, err)
		}
		kinds = append(kinds, event.Event)
		if event.Command != "/bin/rm" || len(event.RunArgv) != 3 || event.RunArgv[1] != "-rf" ||
			!slices.Equal(event.RunEnv, []string{"HOME=/root"}) || !slices.Equal(event.SubmitEnv, []string{"SHELL=/bin/sh"}) {
			t.Errorf("%s event lost a list: %q", event.Event, line)
		}
	}
	if want := []string{"accept", "exit", "reject", "alert"}; !slices.Equal(kinds, want) {
		t.Errorf("events = %q, want %q", kinds, want)
	}
}

// TestAWronglyTypedEntryCannotBlankAnEventField covers the reading of an info
// list that was not validated, such as one recalled from a log.json: an entry
// of another type must not erase the command or its arguments from the audit
// line. ValidateClientMessage refuses such a list from a client.
func TestAWronglyTypedEntryCannotBlankAnEventField(t *testing.T) {
	info := newEventInfo(append(commandInfo(),
		&pb.InfoMessage{Key: "command", Value: &pb.InfoMessage_Numval{Numval: 1}},
		listInfo("command", "/bin/true"),
		&pb.InfoMessage{Key: "runargv", Value: &pb.InfoMessage_Numval{Numval: 1}},
		strInfo("runargv", "true"),
		strInfo("command", ""),
	))

	if e := info.event(eventlog.Accept); e.Command != "/bin/rm" || len(e.RunArgv) != 3 || e.RunArgv[1] != "-rf" {
		t.Errorf("command = %q, argv = %q", e.Command, e.RunArgv)
	}
}
