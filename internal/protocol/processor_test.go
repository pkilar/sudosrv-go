// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/processor_test.go
package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sudosrv/pkg/sudosrv_proto"
	"sync"
	"testing"
	"time"
)

func TestProcessor(t *testing.T) {
	t.Run("ClientToServerMessage", func(t *testing.T) {
		var network bytes.Buffer // Simulate the network buffer

		// Create a processor
		proc := NewProcessor(&network, &network)

		// Create a test message
		clientHello := &sudosrv_proto.ClientHello{ClientId: "test-client/1.0"}
		clientMsg := &sudosrv_proto.ClientMessage{
			Type: &sudosrv_proto.ClientMessage_HelloMsg{HelloMsg: clientHello},
		}

		// Write the message (client -> server)
		if err := proc.WriteClientMessage(clientMsg); err != nil {
			t.Fatalf("WriteClientMessage() failed: %v", err)
		}

		// Read the message
		readMsg, err := proc.ReadClientMessage()
		if err != nil {
			t.Fatalf("ReadClientMessage() failed: %v", err)
		}

		// Validate the content
		readHello := readMsg.GetHelloMsg()
		if readHello == nil {
			t.Fatal("Read message is not a ClientHello")
		}
		if readHello.ClientId != clientHello.ClientId {
			t.Errorf("expected client_id '%s', got '%s'", clientHello.ClientId, readHello.ClientId)
		}
	})

	t.Run("ServerToClientMessage", func(t *testing.T) {
		var network bytes.Buffer

		proc := NewProcessor(&network, &network)

		// Create a test message
		serverHello := &sudosrv_proto.ServerHello{ServerId: "test-server/1.0"}
		serverMsg := &sudosrv_proto.ServerMessage{
			Type: &sudosrv_proto.ServerMessage_Hello{Hello: serverHello},
		}

		// Write the message (server -> client)
		if err := proc.WriteServerMessage(serverMsg); err != nil {
			t.Fatalf("WriteServerMessage() failed: %v", err)
		}

		// Read the message
		readMsg, err := proc.ReadServerMessage()
		if err != nil {
			t.Fatalf("ReadServerMessage() failed: %v", err)
		}

		// Validate the content
		readHello := readMsg.GetHello()
		if readHello == nil {
			t.Fatal("Read message is not a ServerHello")
		}
		if readHello.ServerId != serverHello.ServerId {
			t.Errorf("expected server_id '%s', got '%s'", serverHello.ServerId, readHello.ServerId)
		}
	})

	t.Run("ReadErrorOnShortBuffer", func(t *testing.T) {
		// Provide a buffer that is too short (e.g., only 2 bytes for length prefix)
		network := bytes.NewBuffer([]byte{0x00, 0x01})
		proc := NewProcessor(network, io.Discard)

		_, err := proc.ReadClientMessage()
		if err == nil {
			t.Fatal("ReadClientMessage() should have failed on a short read, but it did not")
		}
	})

	t.Run("ReadErrorOnMessageTooLarge", func(t *testing.T) {
		// Provide a length prefix that exceeds the maxMessageSize
		// Length: 2MB + 1 byte
		src := &headerOnlyReader{header: []byte{0x00, 0x20, 0x00, 0x01}}
		proc := NewProcessor(src, io.Discard)

		// A truncated stream errors too, so the error must be the limit's own
		// and nothing past the header may be asked for.
		_, err := proc.ReadClientMessage()
		if err == nil || !strings.Contains(err.Error(), "exceeds limit of 2097152") {
			t.Fatalf("ReadClientMessage() error = %v, want the size limit refusal", err)
		}
		if src.payloadReads != 0 {
			t.Errorf("payload was read %d times for an oversize frame", src.payloadReads)
		}
	})

	t.Run("NewProcessorWithCloser", func(t *testing.T) {
		var network bytes.Buffer
		mockCloser := &mockCloser{}

		proc := NewProcessorWithCloser(&network, &network, mockCloser)

		// Test that Close() calls the closer
		err := proc.Close()
		if err != nil {
			t.Fatalf("Close() failed: %v", err)
		}

		if !mockCloser.closed {
			t.Error("Close() should have called the closer")
		}
	})

	t.Run("CloseWithoutCloser", func(t *testing.T) {
		var network bytes.Buffer
		proc := NewProcessor(&network, &network)

		// Test that Close() works even without a closer
		err := proc.Close()
		if err != nil {
			t.Fatalf("Close() should not fail when no closer is provided: %v", err)
		}
	})

	t.Run("WriteErrorHandling", func(t *testing.T) {
		// Use a writer that always fails
		failingWriter := &failingWriter{}
		var dummyReader bytes.Buffer
		proc := NewProcessor(&dummyReader, failingWriter)

		clientMsg := &sudosrv_proto.ClientMessage{
			Type: &sudosrv_proto.ClientMessage_HelloMsg{
				HelloMsg: &sudosrv_proto.ClientHello{ClientId: "test"},
			},
		}

		err := proc.WriteClientMessage(clientMsg)
		if err == nil {
			t.Fatal("WriteClientMessage() should have failed with failing writer")
		}
	})

	// Pins serialised writes: each frame reaches the connection whole even when
	// the writer accepts only a few bytes at a time. Without the lock, frames
	// from different goroutines splice together and the stream is corrupt.
	t.Run("ConcurrentWrites", func(t *testing.T) {
		writers := map[string]struct {
			write func(Processor, string) error
			read  func(Processor) (string, error)
		}{
			"client": {
				write: func(p Processor, id string) error {
					return p.WriteClientMessage(&sudosrv_proto.ClientMessage{Type: &sudosrv_proto.ClientMessage_HelloMsg{
						HelloMsg: &sudosrv_proto.ClientHello{ClientId: id},
					}})
				},
				read: func(p Processor) (string, error) {
					msg, err := p.ReadClientMessage()
					return msg.GetHelloMsg().GetClientId(), err
				},
			},
			"server": {
				write: func(p Processor, id string) error {
					return p.WriteServerMessage(&sudosrv_proto.ServerMessage{Type: &sudosrv_proto.ServerMessage_LogId{LogId: id}})
				},
				read: func(p Processor) (string, error) {
					msg, err := p.ReadServerMessage()
					return msg.GetLogId(), err
				},
			},
		}
		for name, tc := range writers {
			t.Run(name, func(t *testing.T) {
				const goroutines, perGoroutine = 8, 25
				network := &trickleWriter{}
				proc := NewProcessor(strings.NewReader(""), network)

				want := make(map[string]bool)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for g := range goroutines {
					ids := make([]string, perGoroutine)
					for i := range ids {
						ids[i] = fmt.Sprintf("writer-%d-message-%d", g, i)
						want[ids[i]] = true
					}
					wg.Go(func() {
						<-start
						for _, id := range ids {
							if err := tc.write(proc, id); err != nil {
								t.Errorf("write: %v", err)
							}
						}
					})
				}
				close(start)
				wg.Wait()

				reader := NewProcessor(&network.buf, io.Discard)
				for range goroutines * perGoroutine {
					id, err := tc.read(reader)
					if err != nil {
						t.Fatalf("stream corrupted, frames interleaved: %v", err)
					}
					if !want[id] {
						t.Fatalf("unexpected or repeated frame %q", id)
					}
					delete(want, id)
				}
			})
		}
	})

	t.Run("InvalidProtobufData", func(t *testing.T) {
		// Create a buffer with valid length but invalid protobuf data
		invalidData := []byte{0x00, 0x00, 0x00, 0x04, 0xFF, 0xFF, 0xFF, 0xFF}
		network := bytes.NewBuffer(invalidData)
		proc := NewProcessor(network, io.Discard)

		_, err := proc.ReadClientMessage()
		if err == nil {
			t.Fatal("ReadClientMessage() should have failed with invalid protobuf data")
		}
	})

	t.Run("ReadServerMessageContextCancellation", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		proc := NewProcessor(serverConn, serverConn)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()

		_, err := proc.ReadServerMessageContext(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ReadServerMessageContext error: got %v, want context deadline", err)
		}
	})

	t.Run("WriteClientMessageContextCancellation", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		proc := NewProcessor(serverConn, serverConn)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()

		msg := &sudosrv_proto.ClientMessage{
			Type: &sudosrv_proto.ClientMessage_HelloMsg{
				HelloMsg: &sudosrv_proto.ClientHello{ClientId: "test"},
			},
		}
		err := proc.WriteClientMessageContext(ctx, msg)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WriteClientMessageContext error: got %v, want context deadline", err)
		}
	})
}

// Mock closer for testing
type mockCloser struct {
	closed bool
}

func (m *mockCloser) Close() error {
	m.closed = true
	return nil
}

// headerOnlyReader serves a length prefix and then records any attempt to read
// the payload behind it.
type headerOnlyReader struct {
	header       []byte
	payloadReads int
}

func (r *headerOnlyReader) Read(p []byte) (int, error) {
	if len(r.header) == 0 {
		r.payloadReads++
		return 0, errors.New("payload read")
	}
	n := copy(p, r.header)
	r.header = r.header[n:]
	return n, nil
}

// trickleWriter accepts a few bytes per call and yields, giving other writers
// every chance to interleave. Its own lock covers single calls only.
type trickleWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *trickleWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p[:min(3, len(p))])
	w.mu.Unlock()
	runtime.Gosched()
	return n, err
}

// Failing writer for testing error conditions
type failingWriter struct{}

func (f *failingWriter) Write(p []byte) (n int, err error) {
	return 0, io.ErrShortWrite
}

type deadlineRecorder struct {
	bytes.Buffer
	calls int
}

func (d *deadlineRecorder) SetWriteDeadline(time.Time) error { d.calls++; return nil }

func TestWithWriteContextNotCancelledNoDeadlineCalls(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &deadlineRecorder{}
	if err := withWriteContext(ctx, w, func() error { _, err := w.Write([]byte("x")); return err }); err != nil {
		t.Fatal(err)
	}
	if w.calls != 0 {
		t.Fatalf("SetWriteDeadline calls = %d, want 0", w.calls)
	}
}

func TestWithWriteContextPrecancelledSkipsFn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &deadlineRecorder{}
	called := false
	err := withWriteContext(ctx, w, func() error { called = true; return nil })
	if !errors.Is(err, context.Canceled) || called || w.calls != 0 {
		t.Fatalf("err=%v called=%v calls=%d", err, called, w.calls)
	}
}

func TestWithWriteContextCancelDuringBlockedWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	err := withWriteContext(ctx, c1, func() error { _, err := c1.Write([]byte("blocked")); return err })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("cancel not prompt: %v", time.Since(start))
	}
	// Deadline must have been reset: a fresh write with a reader succeeds.
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	if err := withWriteContext(ctx2, c1, func() error { _, err := c1.Write([]byte("ok")); return err }); err != nil {
		t.Fatalf("follow-up write: %v", err)
	}
}

func BenchmarkWithWriteContextCancellable(b *testing.B) {
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	w := &deadlineRecorder{}
	b.ReportAllocs()
	for b.Loop() {
		w.Reset()
		_ = withWriteContext(ctx, w, func() error { return nil })
	}
}
