// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// A file cut inside its last record is truncated wherever the cut falls,
// directly after the length prefix included.
func TestDumpReportsAFileCutInsideARecord(t *testing.T) {
	first := journal(t, ttyout(0, "prompt")).Len()
	whole := journal(t, ttyout(0, "prompt"), ttyout(0, "output")).Bytes()

	for end := first + 1; end < len(whole); end++ {
		res := dump(bytes.NewReader(whole[:end]), &bytes.Buffer{}, true)
		if !errors.Is(res.err, io.ErrUnexpectedEOF) || res.messages != 1 {
			t.Errorf("%d bytes into the last record: %d message(s), error %v; want 1 and an unexpected EOF",
				end-first, res.messages, res.err)
		}
	}
	if res := dump(bytes.NewReader(whole[:first]), &bytes.Buffer{}, true); res.err != nil {
		t.Errorf("file ending on a record boundary: %v", res.err)
	}
}
