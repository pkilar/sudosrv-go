// SPDX-License-Identifier: Apache-2.0

package logsrvclient_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sudosrv/internal/logshell"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
)

func frame(t *testing.T, msg *pb.ClientMessage) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := logsrvclient.WriteMessage(&b, msg); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	return b.Bytes()
}

func acceptFrame(t *testing.T) []byte {
	return frame(t, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1},
	}}})
}

func outputFrame(t *testing.T) []byte {
	return frame(t, &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Data: []byte("the last record"),
	}}})
}

// Only an input ending on a record boundary is a clean end. Callers retire a
// journal on io.EOF, so a record cut anywhere must not produce it.
func TestReadMessageReportsEveryCutInsideARecord(t *testing.T) {
	first, last := acceptFrame(t), outputFrame(t)
	for cut := range last {
		r := bytes.NewReader(append(bytes.Clone(first), last[:cut]...))
		if _, err := logsrvclient.ReadMessage(r); err != nil {
			t.Fatalf("cut %d: first record: %v", cut, err)
		}
		want := io.ErrUnexpectedEOF
		if cut == 0 {
			want = io.EOF
		}
		msg, err := logsrvclient.ReadMessage(r)
		if !errors.Is(err, want) || msg != nil {
			t.Errorf("cut %d bytes into the last record: (%v, %v), want %v", cut, msg, err, want)
		}
		if cut > 0 && errors.Is(err, io.EOF) {
			t.Errorf("cut %d bytes into the last record also reads as io.EOF: %v", cut, err)
		}
	}
}

// A record with an empty payload is whole, so its prefix ends on a boundary.
func TestReadMessageAcceptsAnEmptyRecord(t *testing.T) {
	r := bytes.NewReader(binary.BigEndian.AppendUint32(nil, 0))
	if _, err := logsrvclient.ReadMessage(r); err != nil {
		t.Fatalf("empty record: %v", err)
	}
	if _, err := logsrvclient.ReadMessage(r); !errors.Is(err, io.EOF) {
		t.Errorf("after an empty record: %v, want io.EOF", err)
	}
}

// The recording shell validates a journal through this reader before sending
// it and deletes what it believes it delivered.
func TestShellJournalValidationRejectsACutRecord(t *testing.T) {
	first, last := acceptFrame(t), outputFrame(t)
	for _, cut := range []int{1, 3, 4, 5, len(last) - 1} {
		dir := t.TempDir()
		path := filepath.Join(dir, "session.journal")
		data := append(bytes.Clone(first), last[:cut]...)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write journal: %v", err)
		}

		err := logshell.FlushJournal(t.Context(), path, &logshell.Config{})
		if !errors.Is(err, logshell.ErrJournalCorrupt) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut %d: FlushJournal = %v, want a corrupt journal ending unexpectedly", cut, err)
		}

		kept, err := filepath.Glob(filepath.Join(dir, "*"))
		if err != nil || len(kept) != 1 {
			t.Fatalf("cut %d: spool holds %v (%v), want the parked journal", cut, kept, err)
		}
		got, err := os.ReadFile(kept[0])
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("cut %d: parked journal = %d bytes (%v), want %d unchanged", cut, len(got), err, len(data))
		}
	}
}
