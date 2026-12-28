// SPDX-License-Identifier: Apache-2.0
package sudosrv_proto_test

import (
	"bytes"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// sudo's client does not validate the strings it sends, so no string field of
// the schema may do so either: one that did would refuse the whole message.
// The test walks the descriptors so that a field added later is covered.
func TestEveryStringFieldAcceptsArbitraryBytes(t *testing.T) {
	const raw = "a\xff\x80b"

	var walk func(protoreflect.MessageDescriptors)
	checked := 0
	walk = func(mds protoreflect.MessageDescriptors) {
		for i := range mds.Len() {
			md := mds.Get(i)
			walk(md.Messages())
			fields := md.Fields()
			for j := range fields.Len() {
				fd := fields.Get(j)
				if fd.Kind() != protoreflect.StringKind {
					continue
				}
				checked++
				t.Run(string(fd.FullName()), func(t *testing.T) {
					mt, err := protoregistry.GlobalTypes.FindMessageByName(md.FullName())
					if err != nil {
						t.Fatalf("find message type: %v", err)
					}
					msg := mt.New()
					if fd.IsList() {
						msg.Mutable(fd).List().Append(protoreflect.ValueOfString(raw))
					} else {
						msg.Set(fd, protoreflect.ValueOfString(raw))
					}

					wire, err := proto.Marshal(msg.Interface())
					if err != nil {
						t.Fatalf("Marshal: %v", err)
					}
					if !bytes.Contains(wire, []byte(raw)) {
						t.Fatalf("wire %x does not carry the raw bytes", wire)
					}
					got := mt.New()
					if err := proto.Unmarshal(wire, got.Interface()); err != nil {
						t.Fatalf("Unmarshal: %v", err)
					}
					if !proto.Equal(got.Interface(), msg.Interface()) {
						t.Errorf("decoded %v, want %v", got.Interface(), msg.Interface())
					}
				})
			}
		}
	}
	walk(pb.File_sudo_logsrv_proto.Messages())
	if checked == 0 {
		t.Fatal("no string fields found in the schema")
	}
}
