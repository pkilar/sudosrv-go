// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/scan.go
package relay

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// failureRecorder keeps the error its reader failed with, so that a journal that
// could not be read is told apart from one that holds something unreadable.
type failureRecorder struct {
	r   io.Reader
	err error
}

func (f *failureRecorder) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		f.err = err
	}
	return n, err
}

// journalShape describes the whole records of a journal, numbered from 1.
type journalShape struct {
	whole   int64 // their length in bytes
	ended   bool  // one of them is an ExitMessage
	firstIO int   // the number of the first I/O buffer, or 0 with none
	lastIO  int   // the number of the last one, likewise
}

// scanJournal reads a journal up to its end or its first damaged record, and
// describes the whole records before that. damage says what is wrong
// with the record there: a length over the limit, content that does not parse,
// no message type, or an end inside it. It is a property of the bytes, so no
// later attempt reads it differently. err is a failure to read them, which may
// well not happen again.
func scanJournal(journal io.Reader) (shape journalShape, damage, err error) {
	source := &failureRecorder{r: journal}
	records := &byteCounter{r: bufio.NewReader(source)}
	for record := 1; ; record++ {
		msg, readErr := readProtoMessage(records)
		switch {
		case source.err != nil:
			return journalShape{}, nil, fmt.Errorf("read relay journal: %w", source.err)
		case errors.Is(readErr, io.EOF):
			return shape, nil, nil
		case readErr != nil:
			return shape, readErr, nil
		}
		shape.whole = records.n
		if isExitMessage(msg) {
			shape.ended = true
		}
		if stream, _ := extractIoDelay(msg); stream != "" {
			if shape.firstIO == 0 {
				shape.firstIO = record
			}
			shape.lastIO = record
		}
	}
}

// unfinishedIO reports whether the journal at path records an I/O session with
// no ExitMessage, whose delivery waits for the upstream's commit points to
// settle. One that cannot be read is not: its delivery attempt reports why.
func unfinishedIO(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	shape, _, err := scanJournal(f)
	return err == nil && !shape.ended && shape.lastIO > 0
}
