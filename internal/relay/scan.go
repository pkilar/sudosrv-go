// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/scan.go
package relay

import (
	"bufio"
	"errors"
	"fmt"
	"io"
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

// scanJournal reads a journal up to its end or its first damaged record, and
// returns the length of the whole records before that. damage says what is wrong
// with the record there: a length over the limit, content that does not parse,
// no message type, or an end inside it. It is a property of the bytes, so no
// later attempt reads it differently. err is a failure to read them, which may
// well not happen again.
func scanJournal(journal io.Reader) (whole int64, damage, err error) {
	source := &failureRecorder{r: journal}
	records := &byteCounter{r: bufio.NewReader(source)}
	for {
		_, readErr := readProtoMessage(records)
		switch {
		case source.err != nil:
			return 0, nil, fmt.Errorf("read relay journal: %w", source.err)
		case errors.Is(readErr, io.EOF):
			return whole, nil, nil
		case readErr != nil:
			return whole, readErr, nil
		}
		whole = records.n
	}
}
