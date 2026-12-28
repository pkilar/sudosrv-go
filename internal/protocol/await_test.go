// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/await_test.go

package protocol

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

func helloFrame(t *testing.T) (*pb.ClientMessage, []byte) {
	t.Helper()
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "await"}}}
	var wire bytes.Buffer
	if err := NewProcessor(nil, &wire).WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	return msg, wire.Bytes()
}

// Waiting for a message takes nothing from it, however often it is done.
func TestAwaitMessageTakesNothingFromTheMessage(t *testing.T) {
	want, frame := helloFrame(t)
	proc := NewProcessor(bytes.NewReader(bytes.Repeat(frame, 2)), io.Discard)
	for i := range 2 {
		for range 3 {
			if err := proc.AwaitMessage(); err != nil {
				t.Fatalf("AwaitMessage: %v", err)
			}
		}
		got, err := proc.ReadClientMessage()
		if err != nil || !proto.Equal(got, want) {
			t.Fatalf("message %d = %v, %v; want %v", i, got, err, want)
		}
	}
	if err := proc.AwaitMessage(); !errors.Is(err, io.EOF) {
		t.Errorf("AwaitMessage at the end of the stream = %v, want io.EOF", err)
	}
}

// Whether a stream ended between two messages reads the same whether or not the
// message was waited for, also where the only part of it was the byte waited for.
func TestAwaitedMessageCutShortReadsAsItDoesUnawaited(t *testing.T) {
	_, frame := helloFrame(t)
	for cut := 1; cut < len(frame); cut++ {
		_, plain := NewProcessor(bytes.NewReader(frame[:cut]), io.Discard).ReadClientMessage()
		proc := NewProcessor(bytes.NewReader(frame[:cut]), io.Discard)
		if err := proc.AwaitMessage(); err != nil {
			t.Fatalf("cut at %d: AwaitMessage: %v", cut, err)
		}
		_, awaited := proc.ReadClientMessage()
		for _, end := range []error{io.EOF, io.ErrUnexpectedEOF} {
			if errors.Is(awaited, end) != errors.Is(plain, end) {
				t.Errorf("cut at %d: awaited %v, unawaited %v", cut, awaited, plain)
			}
		}
		if cut < 4 && !errors.Is(awaited, io.ErrUnexpectedEOF) {
			t.Errorf("cut at %d: %v, want io.ErrUnexpectedEOF", cut, awaited)
		}
	}
}

// A wait that a read deadline ends can be taken up again.
func TestAwaitMessageCanBeRepeatedAfterADeadline(t *testing.T) {
	want, frame := helloFrame(t)
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	proc := NewProcessor(server, server)

	if err := server.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := proc.AwaitMessage(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("AwaitMessage = %v, want the deadline", err)
	}
	if err := server.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := client.Write(frame)
		written <- err
	}()
	if err := proc.AwaitMessage(); err != nil {
		t.Fatalf("AwaitMessage: %v", err)
	}
	got, err := proc.ReadClientMessage()
	if err != nil || !proto.Equal(got, want) {
		t.Fatalf("message = %v, %v; want %v", got, err, want)
	}
	if err := <-written; err != nil {
		t.Fatalf("Write: %v", err)
	}
}
