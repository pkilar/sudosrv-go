// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/record_json.go

package storage

import (
	"bytes"
	"encoding/json"

	"sudosrv/internal/eventlog"
)

// Every string that goes into log.json or events.jsonl, a client's or the
// server's, is encoded here.
//
// Bytes that are not UTF-8 are escaped now and not when stored: the log summary
// and the session path are built from the bytes as they were sent. Backslashes
// are written as six-character unicode escapes: sudoreplay 1.9.17p2 misreads a
// doubled backslash (fixed in sudo commit b41891f9c) and then neither lists nor
// replays the session. In log.json the line and paragraph separators are
// written as themselves, for the same reader (see writeLineSeparatorsRaw).

// EncodeLogJSON returns meta as the content of a log.json. Records written
// outside this package use it too, so that all are read alike.
func EncodeLogJSON(meta map[string]any) ([]byte, error) {
	data, err := json.MarshalIndent(eventlog.EscapeInvalidUTF8Map(meta), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(spellOutBackslashes(writeLineSeparatorsRaw(data)), '\n'), nil
}

// encodeEventLine returns record as one line of events.jsonl.
func encodeEventLine(record map[string]any) ([]byte, error) {
	data, err := json.Marshal(eventlog.EscapeInvalidUTF8Map(record))
	if err != nil {
		return nil, err
	}
	return append(spellOutBackslashes(data), '\n'), nil
}

// spellOutBackslashes rewrites each escaped backslash of encoded JSON. A
// backslash occurs there only at the start of an escape or as the second
// character of an escaped backslash, so the pairs found from the left are
// exactly the escaped backslashes.
func spellOutBackslashes(encoded []byte) []byte {
	return bytes.ReplaceAll(encoded, []byte{'\\', '\\'}, []byte{'\\', 'u', '0', '0', '5', 'c'})
}
