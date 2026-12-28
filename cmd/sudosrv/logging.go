// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/sudosrv/logging.go

package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"

	"sudosrv/internal/eventlog"
)

// newLogHandler builds the handler of the daemon's operational log.
func newLogHandler(w io.Writer, level slog.Leveler, addSource bool) slog.Handler {
	return slog.NewJSONHandler(controlEscaper{w}, &slog.HandlerOptions{
		Level:     level,
		AddSource: addSource,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.Format(time.RFC3339))
				}
			}
			return escapeAttr(a)
		},
	})
}

// controlEscaper escapes, in each record the handler has marshalled, the
// characters JSON leaves raw that a terminal or a log reader acts on. The
// handler writes a record with one call.
type controlEscaper struct{ w io.Writer }

func (e controlEscaper) Write(record []byte) (int, error) {
	escaped := eventlog.EscapeJSONControls(record)
	n, err := e.w.Write(escaped)
	switch {
	case n == len(escaped):
		return len(record), err
	case err == nil:
		err = io.ErrShortWrite
	}
	return 0, err
}

// escapeAttr writes the bytes of a that are not valid UTF-8 as \xHH. Client
// strings need not be UTF-8, and the JSON handler would put U+FFFD in place of
// each such byte, which hides what it was. Doing it here covers every call that
// logs one. Valid text is unchanged, so a value escaped by its caller stays as
// it is.
func escapeAttr(a slog.Attr) slog.Attr {
	a.Key = eventlog.EscapeInvalidUTF8(a.Key)
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(eventlog.EscapeInvalidUTF8(a.Value.String()))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case json.Marshaler:
			// It writes itself; the handler's own types are among these.
		case error:
			// The handler writes an error as its message.
			if escaped, changed := escapeLogValue(v); changed {
				a.Value = slog.AnyValue(escaped)
			}
		default:
			if escaped, changed := escapeLogValue(v); changed {
				a.Value = slog.AnyValue(escaped)
			}
		}
	}
	return a
}

// errorMessage returns err's message. Error can panic, on a nil pointer most
// often. The handler recovers from that where it formats a value, but not while
// this function looks at it first, so it is recovered from here; ok is false and
// the value is left for the handler to report.
func errorMessage(err error) (message string, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return err.Error(), true
}

// escapeLogValue is escapeAttr for what a list or a map holds. changed reports
// whether anything in v had to be escaped; v itself is never modified.
func escapeLogValue(v any) (escaped any, changed bool) {
	switch v := v.(type) {
	case string:
		return eventlog.EscapeInvalidUTF8(v), !utf8.ValidString(v)
	case error:
		if message, ok := errorMessage(v); ok && !utf8.ValidString(message) {
			return eventlog.EscapeInvalidUTF8(message), true
		}
	case []string:
		if slices.ContainsFunc(v, func(s string) bool { return !utf8.ValidString(s) }) {
			out := slices.Clone(v)
			for i := range out {
				out[i] = eventlog.EscapeInvalidUTF8(out[i])
			}
			return out, true
		}
	case []any:
		out := slices.Clone(v)
		for i := range out {
			if item, ok := escapeLogValue(out[i]); ok {
				out[i], changed = item, true
			}
		}
		if changed {
			return out, true
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, value := range v {
			item, ok := escapeLogValue(value)
			changed = changed || ok || !utf8.ValidString(key)
			out[key] = item
		}
		if changed {
			return eventlog.EscapeInvalidUTF8Map(out), true
		}
	case map[string]string:
		out := make(map[string]any, len(v))
		for key, value := range v {
			changed = changed || !utf8.ValidString(key) || !utf8.ValidString(value)
			out[key] = value
		}
		if changed {
			return eventlog.EscapeInvalidUTF8Map(out), true
		}
	default:
		// A named string type is a string to the encoder.
		if value := reflect.ValueOf(v); value.Kind() == reflect.String && !utf8.ValidString(value.String()) {
			return eventlog.EscapeInvalidUTF8(value.String()), true
		}
	}
	return v, false
}
