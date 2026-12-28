// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"strings"
	"sudosrv/internal/sessions"
	"testing"
	"unicode"
)

// A response shown in a terminal, or split into lines as Unicode does, holds no
// control character and no line separator of a client's, in any field, and still
// parses to the text the client sent.
func TestResponsesHoldNoRawControlCharacters(t *testing.T) {
	// DEL, the first and last C1 control, NEL, CSI, the two separators, and a C0.
	text := "a" + string([]rune{0x7f, 0x80, 0x85, 0x9b, 0x9f, 0x2028, 0x2029, 0x1b}) + "[2Jb"
	info := map[string]any{
		"submituser": text, "submithost": text, "runuser": text, "command": text, "ttyname": text,
		"runargv":  []string{text},
		"k" + text: text,
	}
	srv, reg := newTestServer(t, testToken)
	registerSample(reg, "s1", "local", info, sessions.LiveStats{SessionDir: text, CacheFile: text, Phase: text})
	srv.cfg.ExposeSensitiveFields = true
	ts := withTestServer(t, srv)

	for _, path := range []string{"/api/v1/sessions", "/api/v1/sessions/" + apiID(t, reg, "s1")} {
		body := authedGet(t, ts.URL+path, testToken)
		// The newline that ends the response is the only one there is.
		for _, r := range strings.TrimSuffix(string(body), "\n") {
			if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
				t.Errorf("%s holds a raw %U: %q", path, r, body)
			}
		}
		var parsed any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("%s is not JSON: %v: %q", path, err, body)
		}
		var found int
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				if v == text {
					found++
				}
			case []any:
				for _, e := range v {
					walk(e)
				}
			case map[string]any:
				for _, e := range v {
					walk(e)
				}
			}
		}
		walk(parsed)
		if found < 5 {
			t.Errorf("%s: %d values parse back to the client's text, want them all: %q", path, found, body)
		}
	}
}
