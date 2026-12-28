// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/logjson.go

//go:build unix

package storage

import "bytes"

// writeLineSeparatorsRaw rewrites the escapes \u2028 and \u2029, which
// encoding/json always writes, as the characters themselves. The JSON parser of
// sudo_logsrvd and sudoreplay (lib/eventlog/parse_json.c) decodes only \u00XX
// and reads any other \u escape as the text that follows the backslash.
//
// data is encoded JSON, where a backslash only ever begins an escape.
func writeLineSeparatorsRaw(data []byte) []byte {
	lineSep, paraSep := []byte(string(rune(0x2028))), []byte(string(rune(0x2029)))
	lineEsc, paraEsc := []byte(`\u2028`), []byte(`\u2029`)
	if !bytes.Contains(data, lineEsc) && !bytes.Contains(data, paraEsc) {
		return data
	}
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		switch {
		case bytes.HasPrefix(data, lineEsc):
			out, data = append(out, lineSep...), data[len(lineEsc):]
		case bytes.HasPrefix(data, paraEsc):
			out, data = append(out, paraSep...), data[len(paraEsc):]
		case data[0] == '\\' && len(data) > 1:
			// Taken whole, so that the second backslash of \\ is not read as
			// the start of an escape.
			out, data = append(out, data[:2]...), data[2:]
		default:
			out, data = append(out, data[0]), data[1:]
		}
	}
	return out
}
