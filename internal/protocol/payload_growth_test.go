package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/proto"

	pb "sudosrv/pkg/sudosrv_proto"
)

func lengthPrefix(n int) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(n))
}

// readSizes notes the largest buffer it was asked to fill.
type readSizes struct {
	r       io.Reader
	largest int
}

func (s *readSizes) Read(p []byte) (int, error) {
	s.largest = max(s.largest, len(p))
	return s.r.Read(p)
}

// A length prefix is only a claim: memory for the payload must follow the bytes
// that actually arrive.
func TestLengthPrefixAloneDoesNotAllocateThePayload(t *testing.T) {
	for _, arrived := range []int{0, 1, payloadChunkSize + 1} {
		stream := append(lengthPrefix(MaxMessageSize), make([]byte, arrived)...)
		reader := &readSizes{r: bytes.NewReader(stream)}
		proc := NewProcessor(reader, io.Discard)

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := proc.ReadClientMessage()
		runtime.ReadMemStats(&after)

		if err == nil {
			t.Fatalf("%d bytes arrived: truncated message accepted", arrived)
		}
		if reader.largest > payloadChunkSize {
			t.Errorf("%d bytes arrived: read into a %d byte buffer, want at most %d", arrived, reader.largest, payloadChunkSize)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > 8*payloadChunkSize {
			t.Errorf("%d bytes arrived: allocated %d bytes for a %d byte claim", arrived, got, MaxMessageSize)
		}
	}
}

func TestOversizedLengthIsRefusedBeforeThePayloadIsRead(t *testing.T) {
	reader := &readSizes{r: bytes.NewReader(append(lengthPrefix(MaxMessageSize+1), 1, 2, 3))}
	if _, err := NewProcessor(reader, io.Discard).ReadClientMessage(); err == nil {
		t.Fatal("oversized message accepted")
	}
	if reader.largest != 4 {
		t.Errorf("largest read = %d bytes, want the 4 byte prefix only", reader.largest)
	}
}

// Payloads of every size around the chunk boundaries arrive intact, however the
// stream is cut up.
func TestReadPayloadAcrossChunks(t *testing.T) {
	const c = payloadChunkSize
	for _, n := range []int{0, 1, c - 1, c, c + 1, 2*c - 1, 2 * c, 2*c + 1, 5*c + 17, MaxMessageSize} {
		want := make([]byte, n)
		for i := range want {
			want[i] = byte(i / 251)
		}
		for name, reader := range map[string]io.Reader{
			"whole":      bytes.NewReader(want),
			"halves":     iotest.HalfReader(bytes.NewReader(want)),
			"EOF inline": iotest.DataErrReader(bytes.NewReader(want)),
		} {
			got, err := readPayload(reader, n)
			if err != nil {
				t.Errorf("%d bytes, %s: %v", n, name, err)
			} else if !slices.Equal(got, want) {
				t.Errorf("%d bytes, %s: payload differs (got %d bytes)", n, name, len(got))
			}
		}
	}
}

func TestMaximumSizeMessageRoundTrips(t *testing.T) {
	msg := &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{}}}
	data := make([]byte, MaxMessageSize-64)
	msg.GetTtyoutBuf().Data = data
	for proto.Size(msg) < MaxMessageSize {
		data = append(data, 'x')
		msg.GetTtyoutBuf().Data = data
	}
	if proto.Size(msg) != MaxMessageSize {
		t.Fatalf("message is %d bytes, want %d", proto.Size(msg), MaxMessageSize)
	}
	var wire bytes.Buffer
	proc := NewProcessor(&wire, &wire)
	if err := proc.WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	got, err := proc.ReadClientMessage()
	if err != nil {
		t.Fatalf("ReadClientMessage: %v", err)
	}
	if !proto.Equal(got, msg) {
		t.Error("message changed in transit")
	}
}

// Readers of stored messages take io.EOF to mean a clean end, so a stream cut
// off inside a payload must not report it, wherever the cut falls.
func TestTruncatedPayloadIsNotACleanEnd(t *testing.T) {
	const c = payloadChunkSize
	for _, arrived := range []int{1, c - 1, c, c + 1, 2 * c, 3 * c} {
		stream := append(lengthPrefix(4*c), make([]byte, arrived)...)
		_, err := NewProcessor(bytes.NewReader(stream), io.Discard).ReadClientMessage()
		if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			t.Errorf("cut after %d payload bytes: error = %v, want io.ErrUnexpectedEOF", arrived, err)
		}
	}
}

// A deadline the caller set bounds the payload as well as the length prefix,
// even when the read has a cancellable context.
func TestContextReadKeepsTheCallersDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := NewProcessor(client, client).ReadServerMessageContext(ctx)
		done <- err
	}()
	if _, err := server.Write(lengthPrefix(10)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case err := <-done:
		if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
			t.Errorf("error = %v, want a timeout", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the caller's deadline was cleared: the payload read is unbounded")
		cancel()
		<-done
	}
}

// observingReader records the messages it is told about.
type observingReader struct {
	net.Conn
	r    io.Reader
	seen []*pb.ClientMessage
}

func (o *observingReader) Read(p []byte) (int, error)               { return o.r.Read(p) }
func (o *observingReader) ObserveClientMessage(m *pb.ClientMessage) { o.seen = append(o.seen, m) }

// wrappingReader stands for *tls.Conn: it reads from a connection it exposes
// through NetConn.
type wrappingReader struct {
	io.Reader
	under net.Conn
}

func (w wrappingReader) NetConn() net.Conn { return w.under }

func TestProcessorTellsTheObserverOfEachClientMessage(t *testing.T) {
	hello := &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "test"}}}
	var wire bytes.Buffer
	if err := NewProcessor(&wire, &wire).WriteClientMessage(hello); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
	good := wire.Bytes()
	bad := append(lengthPrefix(2), 0xff, 0xff)

	for name, wrap := range map[string]func(*observingReader) io.Reader{
		"the reader itself": func(o *observingReader) io.Reader { return o },
		"beneath NetConn":   func(o *observingReader) io.Reader { return wrappingReader{Reader: o, under: o} },
	} {
		observer := &observingReader{r: bytes.NewReader(slices.Concat(good, good, bad))}
		proc := NewProcessorWithCloser(wrap(observer), io.Discard, nil)
		for range 2 {
			if _, err := proc.ReadClientMessage(); err != nil {
				t.Fatalf("%s: ReadClientMessage: %v", name, err)
			}
		}
		if _, err := proc.ReadClientMessage(); err == nil {
			t.Fatalf("%s: malformed message accepted", name)
		}
		if len(observer.seen) != 2 || !proto.Equal(observer.seen[0], hello) {
			t.Errorf("%s: observed %d messages, want the 2 well formed ones", name, len(observer.seen))
		}
	}
}
