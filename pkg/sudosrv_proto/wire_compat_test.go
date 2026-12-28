// SPDX-License-Identifier: Apache-2.0
package sudosrv_proto_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"math"
	"os"
	"strings"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// wireCorpusPath holds one "name hex" line per entry of wireCorpus. The bytes
// were produced by the code generated from the proto3 form of the schema, so
// they are the fixed point the current generated code is measured against.
// Do not regenerate the file from current code to make a failure go away: a
// mismatch means the wire format moved.
const wireCorpusPath = "testdata/wire_corpus.txt"

type wireEntry struct {
	name string
	msg  proto.Message
}

func ts(sec int64, nsec int32) *pb.TimeSpec { return &pb.TimeSpec{TvSec: sec, TvNsec: nsec} }

func sampleInfo() []*pb.InfoMessage {
	return []*pb.InfoMessage{
		{Key: "command", Value: &pb.InfoMessage_Strval{Strval: "/bin/cat"}},
		{Key: "runuid", Value: &pb.InfoMessage_Numval{Numval: 0}},
		{Key: "submituid", Value: &pb.InfoMessage_Numval{Numval: math.MinInt64}},
		{Key: "emptystr", Value: &pb.InfoMessage_Strval{Strval: ""}},
		{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"cat", "", "pässwd 密码"}}}},
		{Key: "rungids", Value: &pb.InfoMessage_Numlistval{Numlistval: &pb.InfoMessage_NumberList{Numbers: []int64{0, 1, -1, math.MaxInt64}}}},
		{Key: "emptylist", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{}}},
		{Key: "novalue"},
		{},
	}
}

func iobuf() *pb.IoBuffer {
	return &pb.IoBuffer{Delay: ts(1, 500000000), Data: []byte{0x00, 0xff, 'x', '\n'}}
}

// wireCorpus lists every ClientMessage and ServerMessage variant.
func wireCorpus() []wireEntry {
	return []wireEntry{
		{"client_empty", &pb.ClientMessage{}},
		{"accept", &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{SubmitTime: ts(1700000000, 123456789), InfoMsgs: sampleInfo(), ExpectIobufs: true}}}},
		{"accept_zero", &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{}}}},
		{"reject", &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{SubmitTime: ts(-1, -1), Reason: "not allowed", InfoMsgs: sampleInfo()}}}},
		{"exit", &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{RunTime: ts(3, 4), ExitValue: -2, DumpedCore: true, Signal: "SEGV", Error: "boom"}}}},
		{"restart", &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{LogId: "AAECAwQFBgc=", ResumePoint: ts(9, 0)}}}},
		{"alert", &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{AlertTime: ts(0, 1), Reason: "policy", InfoMsgs: sampleInfo()}}}},
		{"ttyin", &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: iobuf()}}},
		{"ttyout", &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: iobuf()}}},
		{"stdin", &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: iobuf()}}},
		{"stdout", &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: iobuf()}}},
		{"stderr", &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: iobuf()}}},
		{"iobuf_zero", &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{}}}},
		{"winsize", &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: ts(0, 2), Rows: 50, Cols: 132}}}},
		{"suspend", &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: ts(2, 0), Signal: "TSTP"}}}},
		{"hello", &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "sudo/1.9.17"}}}},
		{"server_empty", &pb.ServerMessage{}},
		{"server_hello", &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "sudosrv", Redirect: "other:30343", Servers: []string{"a:1", "", "b:2"}, Subcommands: true}}}},
		{"commit_point", &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: ts(12, 34)}}},
		{"commit_point_zero", &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{}}}},
		{"log_id", &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "AAECAwQFBgc="}}},
		{"log_id_empty", &pb.ServerMessage{Type: &pb.ServerMessage_LogId{}}},
		{"error", &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "nope"}}},
		{"abort", &pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: "stop"}}},
	}
}

func readWireCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	f, err := os.Open(wireCorpusPath)
	if err != nil {
		t.Fatalf("open corpus: %v", err)
	}
	defer f.Close()
	blobs := map[string][]byte{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, enc, _ := strings.Cut(sc.Text(), " ")
		blob, err := hex.DecodeString(enc)
		if err != nil {
			t.Fatalf("corpus entry %q: %v", name, err)
		}
		blobs[name] = blob
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	return blobs
}

func TestWireFormatMatchesProto3Corpus(t *testing.T) {
	blobs := readWireCorpus(t)
	entries := wireCorpus()
	if len(blobs) != len(entries) {
		t.Fatalf("corpus has %d entries, table has %d", len(blobs), len(entries))
	}
	det := proto.MarshalOptions{Deterministic: true}
	for _, e := range entries {
		t.Run(e.name, func(t *testing.T) {
			blob, ok := blobs[e.name]
			if !ok {
				t.Fatalf("no corpus entry")
			}
			got := e.msg.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(blob, got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !proto.Equal(got, e.msg) {
				t.Errorf("decoded %v, want %v", got, e.msg)
			}
			for label, m := range map[string]proto.Message{"decoded": got, "built": e.msg} {
				enc, err := det.Marshal(m)
				if err != nil {
					t.Fatalf("Marshal %s: %v", label, err)
				}
				if !bytes.Equal(enc, blob) {
					t.Errorf("%s message marshals to %x, want %x", label, enc, blob)
				}
			}
		})
	}
}

// Every variant of both wrapper oneofs must be in the corpus, so a new one
// cannot be added without a wire-format entry.
func TestWireCorpusCoversEveryVariant(t *testing.T) {
	seen := map[protoreflect.FullName]bool{}
	for _, e := range wireCorpus() {
		e.msg.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			seen[fd.FullName()] = true
			return true
		})
	}
	for _, m := range []proto.Message{&pb.ClientMessage{}, &pb.ServerMessage{}} {
		fields := m.ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			if name := fields.Get(i).FullName(); !seen[name] {
				t.Errorf("no corpus entry sets %s", name)
			}
		}
	}
}

func TestZeroScalarsAreNotEmitted(t *testing.T) {
	for _, m := range []proto.Message{
		&pb.TimeSpec{},
		&pb.InfoMessage{},
		&pb.ClientHello{},
		&pb.ServerHello{},
		&pb.AcceptMessage{},
		&pb.RejectMessage{},
		&pb.ExitMessage{},
		&pb.RestartMessage{},
		&pb.AlertMessage{},
		&pb.IoBuffer{Data: []byte{}},
		&pb.ChangeWindowSize{},
		&pb.CommandSuspend{},
	} {
		enc, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("Marshal %T: %v", m, err)
		}
		if len(enc) != 0 {
			t.Errorf("zero %T marshals to %x, want no bytes", m, enc)
		}
	}
}

// A peer may put a zero scalar on the wire explicitly. It decodes to the zero
// value and is not echoed back.
func TestExplicitZeroScalarsAreAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		zero proto.Message
	}{
		{"int64 and int32", []byte{0x08, 0x00, 0x10, 0x00}, &pb.TimeSpec{}},
		{"bool", []byte{0x18, 0x00}, &pb.AcceptMessage{}},
		{"string", []byte{0x0a, 0x00}, &pb.ClientHello{}},
		{"bytes", []byte{0x12, 0x00}, &pb.IoBuffer{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.zero.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(tc.wire, got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !proto.Equal(got, tc.zero) {
				t.Errorf("decoded %v, want the zero message", got)
			}
			enc, err := proto.Marshal(got)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if len(enc) != 0 {
				t.Errorf("re-marshalled to %x, want no bytes", enc)
			}
		})
	}
}

// A zero value inside a oneof is meaningful: it says which member is set.
func TestZeroOneofMembersKeepPresence(t *testing.T) {
	var info pb.InfoMessage
	if err := proto.Unmarshal([]byte{0x10, 0x00}, &info); err != nil {
		t.Fatalf("Unmarshal numval: %v", err)
	}
	if _, ok := info.Value.(*pb.InfoMessage_Numval); !ok {
		t.Errorf("Value = %T, want *InfoMessage_Numval", info.Value)
	}
	var srv pb.ServerMessage
	if err := proto.Unmarshal([]byte{0x22, 0x00}, &srv); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if _, ok := srv.Type.(*pb.ServerMessage_Error); !ok {
		t.Errorf("Type = %T, want *ServerMessage_Error", srv.Type)
	}
}

func TestUnknownFieldsSurviveRoundTrip(t *testing.T) {
	// client_id = "a", then unknown field 99 varint 7.
	wire := []byte{0x0a, 0x01, 'a', 0x98, 0x06, 0x07}
	var got pb.ClientHello
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.ClientId != "a" {
		t.Errorf("ClientId = %q, want %q", got.ClientId, "a")
	}
	enc, err := proto.Marshal(&got)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.Equal(enc, wire) {
		t.Errorf("re-marshalled to %x, want %x", enc, wire)
	}
}

// Repeated scalars are written packed, and the unpacked form that a peer is
// allowed to send is still read.
func TestRepeatedNumbersPackedAndUnpacked(t *testing.T) {
	want := &pb.InfoMessage_NumberList{Numbers: []int64{1, 2}}
	packed := []byte{0x0a, 0x02, 0x01, 0x02}
	for name, wire := range map[string][]byte{"packed": packed, "unpacked": {0x08, 0x01, 0x08, 0x02}} {
		var got pb.InfoMessage_NumberList
		if err := proto.Unmarshal(wire, &got); err != nil {
			t.Fatalf("%s: Unmarshal: %v", name, err)
		}
		if !proto.Equal(&got, want) {
			t.Errorf("%s: decoded %v, want %v", name, got.Numbers, want.Numbers)
		}
	}
	enc, err := proto.Marshal(want)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.Equal(enc, packed) {
		t.Errorf("marshals to %x, want %x", enc, packed)
	}
}
