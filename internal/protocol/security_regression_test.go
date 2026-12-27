// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/security_regression_test.go

// Security regression tests: each one pins a protection that already works, so
// that removing it cannot go unnoticed.

package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"strings"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

// Pins the size check ahead of the payload buffer. Without it (or with it moved
// below the make) an unauthenticated peer makes the server allocate up to 4 GiB
// by sending four bytes.
func TestReadRejectsOversizeFrameBeforeAllocating(t *testing.T) {
	reads := map[string]func(Processor) error{
		"client": func(p Processor) error { _, err := p.ReadClientMessage(); return err },
		"server": func(p Processor) error { _, err := p.ReadServerMessage(); return err },
	}
	sizes := []struct {
		name string
		size uint32
	}{
		{"one over", MaxMessageSize + 1},
		{"uint32 max", 0xFFFFFFFF},
	}
	for side, read := range reads {
		for _, tc := range sizes {
			t.Run(side+"/"+tc.name, func(t *testing.T) {
				src := &headerOnlyReader{header: binary.BigEndian.AppendUint32(nil, tc.size)}
				proc := NewProcessor(src, io.Discard)

				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				err := read(proc)
				runtime.ReadMemStats(&after)

				if err == nil || !strings.Contains(err.Error(), "exceeds limit of 2097152") {
					t.Fatalf("error = %v, want the size limit refusal", err)
				}
				if src.payloadReads != 0 {
					t.Errorf("payload was read %d times", src.payloadReads)
				}
				if grew := after.TotalAlloc - before.TotalAlloc; grew >= 1<<20 {
					t.Errorf("refusing the frame allocated %d bytes", grew)
				}
			})
		}
	}
}

// ttyoutOfSize returns a ClientMessage whose encoding is exactly size bytes.
func ttyoutOfSize(t *testing.T, size int) *pb.ClientMessage {
	t.Helper()
	buf := &pb.IoBuffer{Data: make([]byte, size)}
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: buf}}
	// Length prefixes inside the encoding grow with the data, so converge.
	for range 3 {
		buf.Data = buf.Data[:len(buf.Data)-(proto.Size(msg)-size)]
	}
	if got := proto.Size(msg); got != size {
		t.Fatalf("test setup: encoded size %d, want %d", got, size)
	}
	return msg
}

// Pins where the limit sits in both directions: a frame of exactly 2 MiB is
// legitimate, one byte more is refused. A looser bound widens what a peer can
// make the server buffer.
func TestFrameSizeLimitIsExact(t *testing.T) {
	t.Run("read accepts the limit", func(t *testing.T) {
		// Framed by hand so the write-side check plays no part.
		payload, err := proto.Marshal(ttyoutOfSize(t, MaxMessageSize))
		if err != nil {
			t.Fatal(err)
		}
		frame := append(binary.BigEndian.AppendUint32(nil, MaxMessageSize), payload...)

		msg, err := NewProcessor(bytes.NewReader(frame), io.Discard).ReadClientMessage()
		if err != nil {
			t.Fatalf("frame of exactly the limit was refused: %v", err)
		}
		if msg.GetTtyoutBuf() == nil {
			t.Fatal("frame of exactly the limit lost its payload")
		}
	})

	t.Run("write accepts the limit", func(t *testing.T) {
		var out bytes.Buffer
		if err := NewProcessor(&out, &out).WriteClientMessage(ttyoutOfSize(t, MaxMessageSize)); err != nil {
			t.Fatalf("message of exactly the limit was refused: %v", err)
		}
		if out.Len() != 4+MaxMessageSize {
			t.Errorf("wrote %d bytes, want %d", out.Len(), 4+MaxMessageSize)
		}
	})

	t.Run("write refuses one over", func(t *testing.T) {
		var out bytes.Buffer
		err := NewProcessor(&out, &out).WriteClientMessage(ttyoutOfSize(t, MaxMessageSize+1))
		if err == nil || !strings.Contains(err.Error(), "outgoing message size") {
			t.Fatalf("error = %v, want the outgoing size refusal", err)
		}
		if out.Len() != 0 {
			t.Errorf("%d bytes of an oversize message reached the writer", out.Len())
		}
	})
}
