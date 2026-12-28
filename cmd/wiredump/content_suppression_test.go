// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// secretsPerStream is one I/O buffer of each kind, each holding its own marker.
var secretsPerStream = []struct {
	stream, secret string
	wrap           func(*pb.IoBuffer) *pb.ClientMessage
}{
	{"ttyin", "Zq1-ttyin-pw", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: b}}
	}},
	{"ttyout", "Zq2-ttyout-pw", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: b}}
	}},
	{"stdin", "Zq3-stdin-pw", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: b}}
	}},
	{"stdout", "Zq4-stdout-pw", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: b}}
	}},
	{"stderr", "Zq5-stderr-pw", func(b *pb.IoBuffer) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: b}}
	}},
}

// The delays fall on both sides of the gap threshold, which has its own print
// path: the summary of long delays.
func TestDumpWithoutContentPrintsNoBufferOnAnyPath(t *testing.T) {
	for _, delay := range []time.Duration{0, gapThreshold - time.Nanosecond, gapThreshold, time.Hour} {
		var msgs []*pb.ClientMessage
		for _, s := range secretsPerStream {
			msgs = append(msgs, s.wrap(&pb.IoBuffer{Delay: spec(delay), Data: []byte(s.secret + "\r")}))
		}
		recorded := journal(t, msgs...).Bytes()

		var hidden, shown bytes.Buffer
		hiddenResult := dump(bytes.NewReader(recorded), &hidden, false)
		dump(bytes.NewReader(recorded), &shown, true)

		for _, s := range secretsPerStream {
			if strings.Contains(hidden.String(), "Zq") || strings.Contains(strings.Join(hiddenResult.gaps, "\n"), "Zq") {
				t.Fatalf("delay %v: -content=false printed buffer data:\n%s", delay, hidden.String())
			}
			if !strings.Contains(hidden.String(), s.stream) {
				t.Errorf("delay %v: -content=false dropped the %s message", delay, s.stream)
			}
			if !strings.Contains(shown.String(), s.secret) {
				t.Errorf("delay %v: -content=true did not show the %s buffer:\n%s", delay, s.stream, shown.String())
			}
		}
		if want := len(secretsPerStream); delay >= gapThreshold && len(hiddenResult.gaps) != want {
			t.Errorf("delay %v: %d gaps reported without content, want %d", delay, len(hiddenResult.gaps), want)
		}
	}
}

// The same, through the entry point that writes to the terminal.
func TestRunWithoutContentPrintsNoBuffer(t *testing.T) {
	var msgs []*pb.ClientMessage
	for _, s := range secretsPerStream {
		msgs = append(msgs, s.wrap(&pb.IoBuffer{Delay: spec(2 * time.Second), Data: []byte(s.secret)}))
	}
	path := filepath.Join(t.TempDir(), "session.journal")
	if err := os.WriteFile(path, journal(t, msgs...).Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for showContent, want := range map[bool]bool{false: false, true: true} {
		out := captureStdout(t, func() {
			if status := run(path, showContent); status != 0 {
				t.Errorf("run(showContent=%v) = %d, want 0", showContent, status)
			}
		})
		if got := strings.Contains(out, "Zq"); got != want {
			t.Errorf("run(showContent=%v) printed buffer data = %v, want %v:\n%s", showContent, got, want, out)
		}
	}
}

// captureStdout returns what f wrote to standard output.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	stdout := os.Stdout
	os.Stdout = file
	defer func() {
		os.Stdout = stdout
		if err := file.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	f()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	out, err := io.ReadAll(file)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return string(out)
}

// A damaged journal can leave the reader taking buffer bytes for a length.
func TestDumpWithoutContentDoesNotPrintBytesReadAsALength(t *testing.T) {
	const secret = "hunter2!"
	damaged := journal(t, ttyout(0, "prompt"))
	damaged.WriteString(secret)
	asNumber := strconv.FormatUint(uint64(binary.BigEndian.Uint32([]byte(secret))), 10)

	var hidden, shown bytes.Buffer
	res := dump(bytes.NewReader(damaged.Bytes()), &hidden, false)
	dump(bytes.NewReader(damaged.Bytes()), &shown, true)

	if res.err == nil || !strings.Contains(hidden.String(), "does not decode") {
		t.Fatalf("the damage was not reported: err = %v\n%s", res.err, hidden.String())
	}
	if strings.Contains(hidden.String(), asNumber) {
		t.Errorf("-content=false printed four bytes of the file as a number:\n%s", hidden.String())
	}
	if !strings.Contains(shown.String(), asNumber) {
		t.Errorf("-content=true lost the size from the error:\n%s", shown.String())
	}
}

// A journal cut anywhere inside a buffer is reported without quoting it.
func TestDumpWithoutContentOnACutJournalPrintsNoBuffer(t *testing.T) {
	whole := journal(t, ttyout(2*time.Second, "Zq-first"), ttyout(2*time.Second, "Zq-second")).Bytes()
	for end := range whole {
		var out bytes.Buffer
		dump(bytes.NewReader(whole[:end]), &out, false)
		if strings.Contains(out.String(), "Zq") {
			t.Fatalf("cut after %d bytes printed buffer data:\n%s", end, out.String())
		}
	}
}
