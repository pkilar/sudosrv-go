// SPDX-License-Identifier: Apache-2.0
package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// placeholder is marshalled in place of a string and then overwritten on the
// wire with bytes of the same length, which is what a sender that never
// validates UTF-8 (sudo, through protobuf-c) puts there.
const placeholder = "@@@@"

var invalidUTF8 = []struct {
	name string
	raw  string
}{
	{"high bytes", "\xff\xfe\xfd\xfc"},
	{"lone continuation byte", "a\x80bc"},
	{"overlong encoding", "\xc0\xafab"},
	{"surrogate half", "\xed\xa0\x80a"},
	{"truncated rune", "ab\xe2\x82"},
	{"latin-1 file name", "caf\xe9"},
	{"valid multi-byte control", "\xc3\xa9\xc3\xa9"},
}

func stringInfos() []*pb.InfoMessage {
	return []*pb.InfoMessage{
		{Key: "command", Value: &pb.InfoMessage_Strval{Strval: placeholder}},
		{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"cat", placeholder}}}},
		{Key: placeholder, Value: &pb.InfoMessage_Numval{Numval: 1}},
	}
}

// frame builds the framed form of msg as a non-validating sender emits it, with
// every placeholder replaced by raw.
func frame(t *testing.T, msg proto.Message, raw string) []byte {
	t.Helper()
	body, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if len(raw) != len(placeholder) {
		t.Fatalf("replacement %q must be %d bytes", raw, len(placeholder))
	}
	if !bytes.Contains(body, []byte(placeholder)) {
		t.Fatal("message holds no placeholder")
	}
	body = bytes.ReplaceAll(body, []byte(placeholder), []byte(raw))
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestNonUTF8ClientStringsPassThroughFraming(t *testing.T) {
	messages := map[string]*pb.ClientMessage{
		"accept":  {Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{ExpectIobufs: true, InfoMsgs: stringInfos()}}},
		"reject":  {Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{Reason: placeholder, InfoMsgs: stringInfos()}}},
		"alert":   {Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{Reason: placeholder, InfoMsgs: stringInfos()}}},
		"hello":   {Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: placeholder}}},
		"restart": {Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{LogId: placeholder, ResumePoint: &pb.TimeSpec{TvSec: 1}}}},
		"exit":    {Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: 1, Signal: placeholder, Error: placeholder}}},
		"suspend": {Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: &pb.TimeSpec{TvSec: 1}, Signal: placeholder}}},
	}
	for name, msg := range messages {
		for _, tc := range invalidUTF8 {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				wire := frame(t, msg, tc.raw)

				var out bytes.Buffer
				p := NewProcessor(bytes.NewReader(wire), &out)
				got, err := p.ReadClientMessage()
				if err != nil {
					t.Fatalf("ReadClientMessage: %v", err)
				}
				// Writing is the relay's path: its journal and its upstream
				// must receive what the client sent.
				if err := p.WriteClientMessage(got); err != nil {
					t.Fatalf("WriteClientMessage: %v", err)
				}
				if !bytes.Equal(out.Bytes(), wire) {
					t.Errorf("re-framed to %x, want %x", out.Bytes(), wire)
				}
			})
		}
	}
}

func TestNonUTF8ServerStringsPassThroughFraming(t *testing.T) {
	messages := map[string]*pb.ServerMessage{
		"log_id": {Type: &pb.ServerMessage_LogId{LogId: placeholder}},
		"error":  {Type: &pb.ServerMessage_Error{Error: placeholder}},
		"abort":  {Type: &pb.ServerMessage_Abort{Abort: placeholder}},
		"hello": {Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{
			ServerId: placeholder, Redirect: placeholder, Servers: []string{placeholder},
		}}},
	}
	for name, msg := range messages {
		for _, tc := range invalidUTF8 {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				wire := frame(t, msg, tc.raw)

				var out bytes.Buffer
				p := NewProcessor(bytes.NewReader(wire), &out)
				got, err := p.ReadServerMessage()
				if err != nil {
					t.Fatalf("ReadServerMessage: %v", err)
				}
				if err := p.WriteServerMessage(got); err != nil {
					t.Fatalf("WriteServerMessage: %v", err)
				}
				if !bytes.Equal(out.Bytes(), wire) {
					t.Errorf("re-framed to %x, want %x", out.Bytes(), wire)
				}
			})
		}
	}
}

// The decoded value is the client's bytes themselves, not a repaired copy, so
// that later output escaping has the original to work from.
func TestNonUTF8ArgumentIsDecodedVerbatim(t *testing.T) {
	const raw = "\xff\xfe\xfd\xfc"
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{InfoMsgs: stringInfos()}}}

	got, err := NewProcessor(bytes.NewReader(frame(t, msg, raw)), nil).ReadClientMessage()
	if err != nil {
		t.Fatalf("ReadClientMessage: %v", err)
	}
	infos := InfoMsgsToMap(got.GetAcceptMsg().GetInfoMsgs())
	if infos["command"] != raw {
		t.Errorf("command = %q, want %q", infos["command"], raw)
	}
	argv := got.GetAcceptMsg().GetInfoMsgs()[1].GetStrlistval().GetStrings()
	if len(argv) != 2 || argv[1] != raw {
		t.Errorf("runargv = %q, want [%q %q]", argv, "cat", raw)
	}
}
