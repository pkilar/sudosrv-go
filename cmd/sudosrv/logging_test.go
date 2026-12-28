// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/sudosrv/logging_test.go
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// namedString stands for the string types that are not string itself.
type namedString string

type stringError string

func (e stringError) Error() string { return "open " + string(e) + ": denied" }

type lazyString struct{}

func (lazyString) LogValue() slog.Value { return slog.StringValue("lazy\xff") }

// Client strings are bytes. The daemon's log is JSON, and must show the ones
// that are not UTF-8 escaped, not replaced, however they reach it.
func TestDaemonLogShowsInvalidBytesEscaped(t *testing.T) {
	const raw, shown = "a\xff", `a\xff`
	var out bytes.Buffer
	logger := slog.New(newLogHandler(&out, slog.LevelDebug, false))
	list := []string{raw, "plain"}
	logger.With("with", raw).Info("message "+raw,
		"string", raw,
		"error", error(stringError(raw)),
		"wrapped", errors.Join(stringError(raw)),
		"list", list,
		"nested", []any{raw, []string{raw}, map[string]any{raw: raw}},
		"map", map[string]any{"k": raw},
		"strings", map[string]string{raw: raw},
		"named", namedString(raw),
		"lazy", lazyString{},
		slog.Group("group", "inner", raw),
		"key"+raw, "v",
	)

	line := out.String()
	if !utf8.ValidString(line) || strings.ContainsRune(line, utf8.RuneError) || strings.Contains(line, "\x5cufffd") {
		t.Fatalf("record holds raw or replaced bytes: %q", line)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for key, want := range map[string]any{
		"msg":         "message " + shown,
		"with":        shown,
		"string":      shown,
		"error":       "open " + shown + ": denied",
		"wrapped":     "open " + shown + ": denied",
		"list":        []any{shown, "plain"},
		"nested":      []any{shown, []any{shown}, map[string]any{shown: shown}},
		"map":         map[string]any{"k": shown},
		"strings":     map[string]any{shown: shown},
		"named":       shown,
		"lazy":        `lazy\xff`,
		"group":       map[string]any{"inner": shown},
		"key" + shown: "v",
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %#v, want %#v", key, got[key], want)
		}
	}
	if list[0] != raw {
		t.Errorf("the caller's list was changed: %q", list)
	}
}

// An error whose Error panics, a nil pointer most often, is left to the handler,
// which copes with it. Looking at it must not take the daemon down.
func TestDaemonLogSurvivesAnErrorThatPanics(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(newLogHandler(&out, slog.LevelInfo, false))
	var missing *os.PathError
	logger.Info("m", "error", error(missing), "list", []any{error(missing)})
	if !strings.Contains(out.String(), `"msg":"m"`) {
		t.Errorf("record = %q", out.String())
	}
}

// Valid text, backslashes and replacement characters that were sent included,
// is logged as it is, and so is what is already escaped.
func TestDaemonLogLeavesValidTextAlone(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(newLogHandler(&out, slog.LevelInfo, true))
	values := []string{`C:\x41`, "é密", string(utf8.RuneError), `a\xff`}
	logger.Info("m", "list", values, "n", 7, "nil", []string(nil), "error", error(nil), "file", os.Args[0])
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	want := []any{values[0], values[1], values[2], values[3]}
	if !reflect.DeepEqual(got["list"], want) || got["n"] != 7.0 || got["nil"] != nil || got["error"] != nil {
		t.Errorf("record = %v", got)
	}
	if _, ok := got["source"].(map[string]any); !ok {
		t.Errorf("source = %v, want it kept", got["source"])
	}
}
