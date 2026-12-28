// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/oversize_test.go
package eventlog

import (
	"strings"
	"testing"
)

// A syslog.maxlen larger than the socket takes must not cost the record: it is
// split smaller until it goes through.
func TestRecordBeyondTheDatagramLimitIsSplitNotDropped(t *testing.T) {
	argument := strings.Repeat("abcdefg ", 100_000)
	for name, maxLen := range map[string]int{
		"maxlen above the limit": 1 << 20,
		"default maxlen":         DefaultSyslogMaxLen,
	} {
		for _, format := range []string{FormatSudo, FormatJSON} {
			t.Run(name+"/"+format, func(t *testing.T) {
				logs := captureDaemonLog(t)
				path := socketPath(t)
				stop := slowDaemon(t, path, 0)
				sink := syslogTo("unixgram", path)
				sink.maxLen = maxLen
				t.Cleanup(func() { _ = sink.close() })
				l := &Logger{}
				l.replace(&activeSink{sink: sink, format: format, priority: map[EventType]int{Accept: 1}})
				e := &Event{Type: Accept, SubmitUser: "alice", Command: "/bin/echo", RunArgv: []string{"echo", argument}}
				l.Log(e)

				want := e.SudoLine()
				if format == FormatJSON {
					want = e.JSONLine()
				}
				if got := recordOf("alice", stop()); got != want {
					t.Errorf("syslog got %d bytes of the record, want all %d", len(got), len(want))
				}
				for _, entry := range logs.entries(t) {
					if entry["level"] == "ERROR" {
						t.Errorf("reported as not delivered: %.200v", entry)
					}
				}
			})
		}
	}
}
