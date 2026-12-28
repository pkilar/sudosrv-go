// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/eventlog_numberlist_test.go
package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

func numberList(key string, numbers ...int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numlistval{
		Numlistval: &pb.InfoMessage_NumberList{Numbers: numbers},
	}}
}

// The JSON event log carries the group lists of an accept and of a reject, as
// C's does.
func TestJSONEventLogCarriesNumberLists(t *testing.T) {
	eventPath := filepath.Join(t.TempDir(), "events.log")
	_, addr, _ := startFromBody(t, "server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n"+
		"local_storage:\n  log_directory: \""+t.TempDir()+"\"\n"+
		"eventlog:\n  log_type: logfile\n  log_format: json\nlogfile:\n  path: \""+eventPath+"\"\n")

	accept := ioAccept("/bin/sh")
	msg := accept.GetAcceptMsg()
	msg.InfoMsgs = append(msg.InfoMsgs, numberList("rungids", 0, 10), numberList("submitgids", 1000))
	client := dialTestClient(t, addr)
	client.exchange(t, helloMessage())
	if reply := client.exchange(t, accept); reply.GetLogId() == "" {
		t.Fatalf("reply to AcceptMessage = %v, want a log_id", reply)
	}

	reject := &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: msg.SubmitTime,
		Reason:     "not allowed",
		InfoMsgs:   slices.Clone(msg.InfoMsgs),
	}}}
	other := dialTestClient(t, addr)
	other.exchange(t, helloMessage())
	other.post(t, reject)

	for _, event := range []string{"accept", "reject"} {
		var record map[string]any
		err := waitFor(func() bool {
			data, err := os.ReadFile(eventPath)
			if err != nil {
				return false
			}
			for line := range strings.Lines(string(data)) {
				start := strings.IndexByte(line, '{')
				if start < 0 || !strings.HasSuffix(line, "\n") {
					continue
				}
				var got map[string]any
				if err := json.Unmarshal([]byte(line[start:]), &got); err != nil {
					t.Fatalf("event log line %q: %v", line, err)
				}
				if got["event"] == event {
					record = got
					return true
				}
			}
			return false
		}, 5*time.Second)
		if err != nil {
			t.Fatalf("%s record: %v", event, err)
		}
		for key, want := range map[string][]any{"rungids": {0.0, 10.0}, "submitgids": {1000.0}} {
			if !reflect.DeepEqual(record[key], want) {
				t.Errorf("%s record: %s = %v, want %v", event, key, record[key], want)
			}
		}
	}
}

// The periodic metrics line carries the event log's failures.
func TestMetricsIncludeEventLogWriteFailures(t *testing.T) {
	srv, _, _ := startFromBody(t, "server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n"+
		"local_storage:\n  log_directory: \""+t.TempDir()+"\"\neventlog:\n  log_type: none\n")
	if !slices.Contains(srv.metricsAttrs(), any("eventlog_write_failures")) {
		t.Errorf("metrics attributes lack eventlog_write_failures: %v", srv.metricsAttrs())
	}
}
