// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/printable.go
package logshell

import (
	"fmt"
	"strings"
	"sudosrv/internal/eventlog"
)

// Printable writes text that may come from someone else, a log server or a
// file name among them, so that it can neither start a new line nor drive a
// terminal: "#ooo" for control characters and for bytes that are not UTF-8.
func Printable(text string) string {
	text = eventlog.EscapeControl(text)
	var b strings.Builder
	for _, r := range text {
		// The C1 controls and the Unicode line separators, which EscapeControl
		// leaves alone, byte by byte.
		if (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, "#%03o", c)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
