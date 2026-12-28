// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/eventinfo.go

package connection

import (
	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// eventInfo is what the event log takes from a message's info_msgs.
type eventInfo struct {
	strings map[string]string
	lists   map[string][]string
	numbers map[string][]int64
	// incomplete is set when a resumed session's accept could not be read in
	// full.
	incomplete bool
}

// newEventInfo reads an info list as C's evlog_new does: an entry of the wrong
// type for its key is ignored rather than allowed to displace a good one.
func newEventInfo(msgs []*pb.InfoMessage) *eventInfo {
	info := &eventInfo{strings: make(map[string]string), lists: make(map[string][]string), numbers: make(map[string][]int64)}
	for _, msg := range protocol.RecordedInfo(msgs) {
		switch v := msg.GetValue().(type) {
		case *pb.InfoMessage_Strval:
			if v.Strval != "" {
				info.strings[msg.GetKey()] = v.Strval
			}
		case *pb.InfoMessage_Strlistval:
			info.lists[msg.GetKey()] = protocol.StringList(v.Strlistval)
		case *pb.InfoMessage_Numlistval:
			if protocol.TakesNumberList(msg.GetKey()) {
				info.numbers[msg.GetKey()] = protocol.NumberList(v.Numlistval)
			}
		}
	}
	return info
}

// identifies reports whether the fields name who ran what, and where.
func (i *eventInfo) identifies() bool {
	for _, key := range []string{"submituser", "submithost", "runuser", "command"} {
		if i.strings[key] == "" {
			return false
		}
	}
	return true
}

// event builds the record of type t that these fields describe.
func (i *eventInfo) event(t eventlog.EventType) *eventlog.Event {
	e := eventlog.FromInfoMap(t, i.strings)
	e.RunArgv = i.lists["runargv"]
	e.RunEnv = i.lists["runenv"]
	e.SubmitEnv = i.lists["submitenv"]
	// C records these with accepts and rejects only.
	if t == eventlog.Accept || t == eventlog.Reject {
		e.NumberLists = i.numbers
	}
	return e
}
