// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/json_escape.go
package eventlog

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// separatorEscaper writes the line and paragraph separators as escapeControl
// writes a control character, byte by byte in octal, for the submitting user's
// name ahead of a json record.
var separatorEscaper = strings.NewReplacer(
	string(rune(0x2028)), "#342#200#250",
	string(rune(0x2029)), "#342#200#251")

// EscapeJSONControls writes DEL, the C1 controls (U+0080 to U+009F) and the line
// and paragraph separators (U+2028, U+2029) of a JSON text as six-character
// escapes. JSON lets them stand raw in a string, but a terminal obeys the
// controls, and readers that split lines as Unicode does, such as Python's
// str.splitlines, end a line at U+0085, U+2028 and U+2029, inside a record. What
// the text parses to is unchanged: valid JSON holds these only within strings,
// keys included, and never straight after the backslash of an escape.
//
// It serves the event log's json lines, the daemon's own log and the management
// API's responses. It is not for a session's log.json, which sudo's parser
// reads.
//
// The text is returned as it is when there is nothing to escape, and is never
// modified.
func EscapeJSONControls(text []byte) []byte {
	const (
		del, lastC1                  = 0x7f, 0x9f
		lineSeparator, paraSeparator = 0x2028, 0x2029
		backslash                    = 0x5c
	)
	var out []byte
	copied := 0 // how much of text is in out
	for i := 0; i < len(text); {
		if text[i] < del {
			i++
			continue
		}
		r, size := utf8.DecodeRune(text[i:])
		if r >= del && r <= lastC1 || r == lineSeparator || r == paraSeparator {
			out = fmt.Appendf(append(out, text[copied:i]...), "%cu%04x", backslash, r)
			copied = i + size
		}
		i += size
	}
	if copied == 0 {
		return text
	}
	return append(out, text[copied:]...)
}
