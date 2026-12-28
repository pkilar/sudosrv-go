// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

// The daemon's log holds no raw control or line separator, whatever part of a
// record a client's text is in, and each value parses back to what it was.
func TestDaemonLogLeavesNoControlRaw(t *testing.T) {
	var b strings.Builder
	for r := rune(0x7e); r <= 0xa0; r++ {
		b.WriteRune(r)
	}
	b.WriteRune(0x2028)
	b.WriteRune(0x2029)
	b.WriteString("é")
	text := b.String()

	var out bytes.Buffer
	logger := slog.New(newLogHandler(&out, slog.LevelInfo, true))
	logger.With("with"+text, text).WithGroup("group"+text).Info("message "+text,
		"key"+text, text,
		"error", errors.New(text),
		"list", []string{text},
		"map", map[string]any{text: []any{text}},
		"struct", struct{ Name string }{text})
	logger.Info("second")

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), out.String())
	}
	for _, r := range lines[0] {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 {
			t.Fatalf("line holds %U raw: %q", r, lines[0])
		}
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("Unmarshal %q: %v", lines[0], err)
	}
	want := map[string]any{
		"key" + text: text,
		"error":      text,
		"list":       []any{text},
		"map":        map[string]any{text: []any{text}},
		"struct":     map[string]any{"Name": text},
	}
	if group := got["group"+text]; !reflect.DeepEqual(group, want) {
		t.Errorf("group = %q, want %q", group, want)
	}
	if got["msg"] != "message "+text || got["with"+text] != text {
		t.Errorf("msg = %q, with = %q", got["msg"], got["with"+text])
	}
}

// What the writer under the escaping one does not take is an error, never a
// record counted as written.
func TestControlEscaperReportsAShortWrite(t *testing.T) {
	failure := errors.New("disk full")
	record := []byte("\"\x7f\"\n")
	for name, tc := range map[string]struct {
		under io.Writer
		want  error
	}{
		"error": {writerFunc(func([]byte) (int, error) { return 0, failure }), failure},
		"short": {writerFunc(func(p []byte) (int, error) { return len(p) - 1, nil }), io.ErrShortWrite},
	} {
		if _, err := (controlEscaper{tc.under}).Write(record); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	whole := writerFunc(func(p []byte) (int, error) { return len(p), nil })
	if n, err := (controlEscaper{whole}).Write(record); n != len(record) || err != nil {
		t.Errorf("Write = %d, %v; want %d", n, err, len(record))
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
