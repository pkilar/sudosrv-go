// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/reload_test.go

//go:build unix

// These tests pin what a restart makes of a stored session, and what a session
// leaves behind for the next reader of it.

package storage

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// A session recorded without compression is resumed after compress was turned
// on, and stays uncompressed: the streams it had and the ones it creates.
func TestPlainSessionResumedUnderCompressStaysPlain(t *testing.T) {
	for _, recorded := range []string{"recorded as such", "stored before it was recorded"} {
		t.Run(recorded, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := recordSession(t, cfg, ioMsg("ttyout", 1, "first "))
			if recorded != "recorded as such" {
				forgetCompression(t, s.sessionDir, nil)
			}
			compressing := *cfg
			compressing.Compress = true

			r := resumeSession(t, &compressing, s.LogID(), 1)
			send(t, r, ioMsg("ttyout", 1, "second"))
			// ttyin is created now, by the resumed session.
			send(t, r, ioMsg("ttyin", 1, "typed"))
			send(t, r, exitClientMsg())

			for name, want := range map[string]string{"ttyout": "first second", "ttyin": "typed"} {
				if got := mustRead(t, filepath.Join(s.sessionDir, name)); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			if got, ok := readLogJSON(t, s.sessionDir)[compressedKey]; ok && got != false {
				t.Errorf("log.json %s = %#v", compressedKey, got)
			}
		})
	}
}

// A compressed session is refused whichever way compress is set now, and its
// streams are left exactly as they were.
func TestCompressedSessionIsLeftAloneByARefusedRestart(t *testing.T) {
	cfg := eventTestConfig(t)
	cfg.Compress = true
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "original output"))
	before := mustRead(t, filepath.Join(s.sessionDir, "ttyout"))

	for _, compress := range []bool{false, true} {
		now := *cfg
		now.Compress = compress
		mustRefuseRestart(t, &now, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 1})
	}
	after := mustRead(t, filepath.Join(s.sessionDir, "ttyout"))
	if after != before {
		t.Fatalf("ttyout changed")
	}
	zr, err := gzip.NewReader(strings.NewReader(after))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil || string(got) != "original output" {
		t.Errorf("ttyout holds %q, %v", got, err)
	}
}

// Numbers past 2^53 cannot pass through a float64.
func TestRestartKeepsStoredNumbersExactly(t *testing.T) {
	cfg := eventTestConfig(t)
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "x"))
	numbers := map[string]string{
		"above_2_53": "9007199254740993",
		"max_int64":  "9223372036854775807",
		"min_int64":  "-9223372036854775808",
		"past_int64": "18446744073709551617",
		"fraction":   "0.1000000000000000055511151231257827",
		"list":       "[9007199254740993,27]",
	}
	meta := readLogJSON(t, s.sessionDir)
	for key, number := range numbers {
		meta[key] = json.RawMessage(number)
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.sessionDir, fileLogJSON)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	r := resumeSession(t, cfg, s.LogID(), 1)
	send(t, r, exitClientMsg())

	var after map[string]json.RawMessage
	if err := json.Unmarshal([]byte(mustRead(t, path)), &after); err != nil {
		t.Fatal(err)
	}
	for key, want := range numbers {
		var got bytes.Buffer
		if err := json.Compact(&got, after[key]); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if got.String() != want {
			t.Errorf("%s = %s, want %s", key, got.String(), want)
		}
	}
}

// A log.json that is not one object refuses the restart. It does not panic the
// server, and it is left as it was found.
func TestRestartRefusesCorruptLogJSON(t *testing.T) {
	contents := map[string]string{
		"null":                 "null",
		"null with newline":    "null\n",
		"array":                "[]",
		"array of objects":     `[{"a":1}]`,
		"string":               `"log"`,
		"number":               "7",
		"boolean":              "true",
		"empty":                "",
		"white space":          "  \n",
		"cut short":            `{"command": "/bin/`,
		"null after object":    "{} null",
		"two objects":          "{}{}",
		"junk after object":    "{}\nx",
		"closing brace twice":  "{}}",
		"object after garbage": "x{}",
	}
	for name, content := range contents {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			s := recordSession(t, cfg, ioMsg("ttyout", 1, "x"))
			path := filepath.Join(s.sessionDir, fileLogJSON)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}

			err := mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 1})
			if !errors.Is(err, errCorruptLogJSON) {
				t.Errorf("error = %v, want errCorruptLogJSON", err)
			}
		})
	}
}

// sudo_logsrvd ends log.json with a newline after the closing brace; white
// space there is not a second value.
func TestRestartAcceptsTrailingWhiteSpaceInLogJSON(t *testing.T) {
	cfg := eventTestConfig(t)
	s := recordSession(t, cfg, ioMsg("ttyout", 1, "x"))
	path := filepath.Join(s.sessionDir, fileLogJSON)
	if err := os.WriteFile(path, []byte(mustRead(t, path)+" \n\n\t"), 0o600); err != nil {
		t.Fatal(err)
	}
	resumeSession(t, cfg, s.LogID(), 1)
}

func TestCompletedTimingModeFollowsIologMode(t *testing.T) {
	modes := []struct{ configured, sealed fs.FileMode }{
		{0o600, 0o400},
		{0o640, 0o440},
		{0o660, 0o440},
		{0o644, 0o444},
	}
	for _, mode := range modes {
		t.Run(mode.configured.String(), func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			cfg.FilePermissions = uint32(mode.configured)
			s := recordSession(t, cfg, ioMsg("ttyout", 1, "x"))
			r := resumeSession(t, cfg, s.LogID(), 1)
			send(t, r, exitClientMsg())

			info, err := os.Stat(filepath.Join(s.sessionDir, fileTiming))
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != mode.sealed {
				t.Errorf("timing mode = %#o, want %#o", got, mode.sealed)
			}
			// The mode alone still says that the session is complete.
			err = mustRefuseRestart(t, cfg, s.LogID(), s.sessionDir, &pb.TimeSpec{TvNsec: 1})
			if !errors.Is(err, errTimingReadOnly) {
				t.Errorf("error = %v, want errTimingReadOnly", err)
			}
		})
	}
}

// encoding/json writes U+2028 and U+2029 as escapes that sudo's log.json parser
// reads as the text "u2028", so they are stored as they are.
func TestLogJSONHoldsLineSeparatorsRaw(t *testing.T) {
	lineSep, paraSep := string(rune(0x2028)), string(rune(0x2029))
	// The second argument is the six characters of the escape, typed by a
	// user: they must stay that.
	values := map[string]string{
		"separators":      "a" + lineSep + "b" + paraSep + "c",
		"typed escape":    `a\u2028b`,
		"typed, then raw": `\u2029` + paraSep,
		"backslash, raw":  `\u005c` + lineSep + `\` + paraSep,
	}
	for kind, iobufs := range sessionKinds {
		t.Run(kind, func(t *testing.T) {
			cfg := eventTestConfig(t)
			accept := createTestAcceptMessage()
			accept.ExpectIobufs = iobufs
			for key, value := range values {
				accept.InfoMsgs = append(accept.InfoMsgs, strInfoMsg(key, value))
			}
			var dir string
			if iobufs {
				s := startSession(t, cfg, accept)
				dir = s.sessionDir
			} else {
				s, err := NewEventSession(uuid.NewV4(), accept, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				dir = s.sessionDir
			}

			data := mustRead(t, filepath.Join(dir, fileLogJSON))
			if !strings.Contains(data, values["separators"]) {
				t.Errorf("log.json does not hold the separators raw:\n%s", data)
			}
			meta := readLogJSON(t, dir)
			for key, want := range values {
				if meta[key] != want {
					t.Errorf("%s reads back as %q, want %q", key, meta[key], want)
				}
			}
			// An escape is left only where a backslash was typed.
			unescaped := strings.ReplaceAll(data, `\\`, "")
			for _, escape := range []string{`\u2028`, `\u2029`} {
				if strings.Contains(unescaped, escape) {
					t.Errorf("log.json still holds the escape %s:\n%s", escape, data)
				}
			}
		})
	}
}

// A completed session's timing file has no write bit, and with the default
// iolog_mode no group bit either. A later session in the same directory must
// still be able to replace it.
func TestNewSessionReplacesSealedTimingFile(t *testing.T) {
	cfg, sessionDir := fixedPathConfig(t)
	cfg.FilePermissions = 0o600
	first := startSession(t, cfg, createTestAcceptMessage())
	send(t, first, exitClientMsg())

	second := startSession(t, cfg, createTestAcceptMessage())
	send(t, second, ioMsg("ttyout", 1, "again"))
	info, err := os.Stat(filepath.Join(sessionDir, fileTiming))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("timing mode while recording = %#o, want 0600", got)
	}
}

// The check against the parser the escapes matter to.
func TestSudoreplayListsLineSeparatorsAsStored(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	command := "/bin/echo" + string(rune(0x2028)) + "x" + string(rune(0x2029))
	cfg := eventTestConfig(t)
	accept := createTestAcceptMessage()
	for _, info := range accept.InfoMsgs {
		if info.Key == "command" {
			info.Value = &pb.InfoMessage_Strval{Strval: command}
		}
	}
	s := startSession(t, cfg, accept)
	send(t, s, exitClientMsg())

	listed, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
	if err != nil || !bytes.Contains(listed, []byte("COMMAND="+command)) {
		t.Fatalf("sudoreplay -l: %v\n%q", err, listed)
	}
}
