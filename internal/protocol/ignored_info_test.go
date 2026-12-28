// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/ignored_info_test.go
package protocol_test

import (
	"slices"
	"strings"
	"testing"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

func valueless(key string) *pb.InfoMessage { return &pb.InfoMessage{Key: key} }

// requireNotRecorded asserts that no reader of the list is handed key.
func requireNotRecorded(t *testing.T, info []*pb.InfoMessage, key string) {
	t.Helper()
	if got, ok := protocol.InfoMsgsToMap(info)[key]; ok {
		t.Errorf("InfoMsgsToMap records %s = %v", key, got)
	}
	isKey := func(m *pb.InfoMessage) bool { return m.GetKey() == key }
	if slices.ContainsFunc(protocol.RecordedInfo(info), isKey) {
		t.Errorf("RecordedInfo keeps %s", key)
	}
	for name, msg := range eventMessages(eventTime, info) {
		if got := protocol.IgnoredInfoKeys(msg); !slices.Equal(got, []string{key}) {
			t.Errorf("%s: IgnoredInfoKeys = %q, want only %s", name, got, key)
		}
	}
}

func requireIOAcceptRefusedForRunargv(t *testing.T, info []*pb.InfoMessage) {
	t.Helper()
	messages := eventMessages(eventTime, info)
	err := protocol.ValidateClientMessage(messages["accept"], protocol.NoSession)
	if err == nil || !strings.Contains(err.Error(), "missing required field: runargv") {
		t.Errorf("I/O accept: error = %v, want a missing runargv", err)
	}
	for _, name := range []string{"event accept", "reject", "alert"} {
		if err := protocol.ValidateClientMessage(messages[name], protocol.NoSession); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

// sudo_sendlog sends a key with no value for what the log it replays lacks.
func TestInfoEntryWithoutAValueIsNotRecorded(t *testing.T) {
	for _, key := range []string{"source", "ttyname", "runcwd", "lines", "runenv", "logsh_session", "nothing"} {
		t.Run(key, func(t *testing.T) {
			info := with(valueless(key))
			requireAccepted(t, eventTime, info)
			requireNotRecorded(t, info, key)
		})
	}
}

// An entry that is not recorded still takes its key: otherwise a message could
// carry two entries under one key and leave each reader to pick.
func TestAnEntryThatIsNotRecordedStillCountsAsARepeat(t *testing.T) {
	for name, pair := range map[string][]*pb.InfoMessage{
		"valueless then real": {valueless("source"), str("source", "a")},
		"real then valueless": {str("source", "a"), valueless("source")},
		"two valueless":       {valueless("source"), valueless("source")},
		"zero then real":      {num("lines", 0), num("lines", 24)},
		"wrong type then real": {
			str("runuid", "0"), num("runuid", 0),
		},
	} {
		t.Run(name, func(t *testing.T) {
			info := slices.DeleteFunc(with(), func(m *pb.InfoMessage) bool { return m.GetKey() == pair[0].GetKey() })
			requireRefused(t, eventTime, append(info, pair...), "sent twice")
		})
	}
}

func TestEveryIgnoredKeyIsReported(t *testing.T) {
	info := with(valueless("source"), num("columns", 0), str("lines", "x"), valueless("ttyname"))
	for name, msg := range eventMessages(eventTime, info) {
		if got, want := protocol.IgnoredInfoKeys(msg), []string{"source", "columns", "lines", "ttyname"}; !slices.Equal(got, want) {
			t.Errorf("%s: IgnoredInfoKeys = %q, want %q", name, got, want)
		}
	}
	for name, msg := range eventMessages(eventTime, with()) {
		if got := protocol.IgnoredInfoKeys(msg); got != nil {
			t.Errorf("%s: IgnoredInfoKeys of a complete list = %q", name, got)
		}
	}
}

// Leaving entries out must not change the message: a relay journals and
// forwards it as the client sent it.
func TestRecordedInfoLeavesTheListAsItWas(t *testing.T) {
	info := with(valueless("source"), num("lines", 0))
	before := slices.Clone(info)
	_ = protocol.RecordedInfo(info)
	_ = protocol.InfoMsgsToMap(info)
	for _, msg := range eventMessages(eventTime, info) {
		_ = protocol.ValidateClientMessage(msg, protocol.NoSession)
	}
	if !slices.Equal(info, before) {
		t.Errorf("the list was changed: %v", info)
	}
}

// An ignored entry is never a way past a rule about what a path may hold: the
// value is in no path.
func TestAValueInNoRecordIsInNoPath(t *testing.T) {
	requireAccepted(t, eventTime, with(str("runuid", "..")))
	requireNotRecorded(t, with(str("runuid", "..")), "runuid")
}
