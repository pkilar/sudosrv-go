// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/infomsg_numberlist_test.go
package protocol

import (
	"slices"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"
)

func numberListMsg(key string, l *pb.InfoMessage_NumberList) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numlistval{Numlistval: l}}
}

func TestInfoMsgsToMapKeepsNumberLists(t *testing.T) {
	sent := &pb.InfoMessage_NumberList{Numbers: []int64{0, 27}}
	got := InfoMsgsToMap([]*pb.InfoMessage{
		numberListMsg("rungids", sent),
		numberListMsg("empty", &pb.InfoMessage_NumberList{}),
		numberListMsg("unset", nil),
	})

	// The record outlives the message it came from.
	sent.Numbers[0] = 99
	for key, want := range map[string][]int64{"rungids": {0, 27}, "empty": {}, "unset": {}} {
		list, ok := got[key].([]int64)
		if !ok || list == nil || !slices.Equal(list, want) {
			t.Errorf("%s = %#v, want %#v", key, got[key], want)
		}
	}
}

func TestInfoMsgsToMapLeavesNumberListsOutOfTypedKeys(t *testing.T) {
	list := &pb.InfoMessage_NumberList{Numbers: []int64{1}}
	got := InfoMsgsToMap([]*pb.InfoMessage{
		{Key: "command", Value: &pb.InfoMessage_Strval{Strval: "/bin/ls"}},
		numberListMsg("command", list),
		numberListMsg("runuid", list),
		numberListMsg("", list),
		numberListMsg("submitgids", list),
	})
	if got["command"] != "/bin/ls" {
		t.Errorf("command = %#v, want the string", got["command"])
	}
	if _, ok := got["runuid"]; ok {
		t.Errorf("runuid = %#v, want it left out", got["runuid"])
	}
	if len(got) != 2 {
		t.Errorf("got %v, want command and submitgids only", got)
	}
}
