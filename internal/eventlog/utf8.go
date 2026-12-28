// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/utf8.go

package eventlog

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Client strings are bytes, as they are in C, and need not be UTF-8. JSON must
// be, and encoding/json puts U+FFFD in place of each byte that is not, which
// hides what the byte was. Everything that writes a client string as JSON passes
// it through these first.

// EscapeInvalidUTF8 returns s with every byte that is not part of valid UTF-8
// written as the four characters backslash, x and two lowercase hex digits.
// Valid text, backslashes included, is returned as it is.
func EscapeInvalidUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// EscapeInvalidUTF8Map returns a copy of m in which every string, the keys and
// the contents of nested lists and maps included, has been through
// EscapeInvalidUTF8. m is not changed.
//
// No entry is lost: should an escaped key already be taken, by a key that was
// sent spelled that way, a number is added to it.
func EscapeInvalidUTF8Map(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	var invalid []string
	for key, value := range m {
		if utf8.ValidString(key) {
			out[key] = escapeValue(value)
		} else {
			invalid = append(invalid, key)
		}
	}
	// Sorted, so that the same map is always written the same way.
	slices.Sort(invalid)
	for _, key := range invalid {
		escaped := EscapeInvalidUTF8(key)
		name := escaped
		for n := 2; ; n++ {
			if _, taken := out[name]; !taken {
				break
			}
			name = fmt.Sprintf("%s#%d", escaped, n)
		}
		out[name] = escapeValue(m[key])
	}
	return out
}

// escapeValue handles the types a session record is made of. Anything else
// holds no client string.
func escapeValue(v any) any {
	switch v := v.(type) {
	case string:
		return EscapeInvalidUTF8(v)
	case []string:
		out := slices.Clone(v) // nil stays nil and empty stays empty
		for i := range out {
			out[i] = EscapeInvalidUTF8(out[i])
		}
		return out
	case []any:
		out := slices.Clone(v)
		for i := range out {
			out[i] = escapeValue(out[i])
		}
		return out
	case map[string]any:
		return EscapeInvalidUTF8Map(v)
	default:
		return v
	}
}
