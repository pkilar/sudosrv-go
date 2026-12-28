// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/json_order_test.go
package eventlog

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// keysInOrder returns the keys of a JSON object as they are written.
func keysInOrder(t *testing.T, line string) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		t.Fatalf("not an object: %v, %v", token, err)
	}
	var keys []string
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		key, ok := token.(string)
		if !ok {
			t.Fatalf("key = %v", token)
		}
		keys = append(keys, key)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			t.Fatalf("value of %q: %v", key, err)
		}
	}
	return keys
}

func fullEvent() *Event {
	return &Event{
		Type: Accept, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		SubmitUser: "alice", SubmitHost: "h", TTYName: "/dev/pts/0", RunChroot: "/c", RunCwd: "/w",
		RunUser: "root", RunGroup: "wheel", Command: "/bin/true",
		RunArgv: []string{"true"}, RunEnv: []string{"A=1"}, SubmitEnv: []string{"B=2"},
		NumberLists: map[string][]int64{"submitgids": {1000, 4}, "rungids": {0}, "empty": {}},
		TSID:        "000001", Offset: 1500 * time.Millisecond, Reason: "why", ExitValue: "0", Signal: "KILL",
	}
}

// What identifies an event is written ahead of what the client can make long,
// so that a daemon that cuts a long record keeps it.
func TestJSONKeyOrder(t *testing.T) {
	line := fullEvent().JSONLine()
	want := []string{
		"event", "timestamp", "tsid", "iolog_offset", "exit_value", "signal", "reason",
		"submituser", "submithost", "runuser", "rungroup", "command", "runchroot", "runcwd", "ttyname",
		"empty", "rungids", "submitgids",
		"runargv", "runenv", "submitenv",
	}
	if got := keysInOrder(t, line); !slices.Equal(got, want) {
		t.Errorf("keys = %v\nwant   %v", got, want)
	}
	if !json.Valid([]byte(line)) || strings.Contains(line, "\n") {
		t.Errorf("not one JSON object on one line: %q", line)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for key, want := range map[string]any{
		"rungids":      []any{0.0},
		"submitgids":   []any{1000.0, 4.0},
		"empty":        []any{},
		"iolog_offset": map[string]any{"seconds": 1.0, "nanoseconds": 500000000.0},
		"runargv":      []any{"true"},
		"timestamp":    "2026-01-02T03:04:05Z",
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %#v, want %#v", key, got[key], want)
		}
	}

	// The record of a rejection with nothing but a user is still an object.
	if got := keysInOrder(t, (&Event{Type: Reject, SubmitUser: "bob"}).JSONLine()); !slices.Equal(got,
		[]string{"event", "timestamp", "submituser"}) {
		t.Errorf("keys of a sparse event = %v", got)
	}
}

// A number list cannot pass itself off as a field the server writes, present in
// the record or not, and none is lost for trying.
func TestNumberListCannotTakeARecordKey(t *testing.T) {
	e := &Event{Type: Accept, SubmitUser: "alice", NumberLists: map[string][]int64{
		"tsid": {1}, "tsid#2": {2}, "event": {3}, "submituser": {4}, "bad\xff": {5}, "bad\\xff": {6},
	}}
	line := e.JSONLine()
	keys := keysInOrder(t, line)
	sorted := slices.Sorted(slices.Values(keys))
	if len(slices.Compact(sorted)) != len(keys) {
		t.Fatalf("a key is written twice: %q", line)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got["event"] != "accept" || got["submituser"] != "alice" || got["tsid"] != nil {
		t.Errorf("a server field was taken: %q", line)
	}
	var numbers []float64
	for _, value := range got {
		if list, ok := value.([]any); ok {
			for _, n := range list {
				number, _ := n.(float64)
				numbers = append(numbers, number)
			}
		}
	}
	slices.Sort(numbers)
	if !slices.Equal(numbers, []float64{1, 2, 3, 4, 5, 6}) {
		t.Errorf("lists written = %v, want all six: %q", numbers, line)
	}
}
