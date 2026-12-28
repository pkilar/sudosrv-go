// SPDX-License-Identifier: Apache-2.0
// Filename: internal/api/invalid_utf8_test.go

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"sudosrv/internal/sessions"
)

func TestResponsesShowInvalidBytesAsVisibleEscapes(t *testing.T) {
	const raw, text = "\xff\xc0\xaf", `\xff\xc0\xaf`
	info := map[string]any{
		"submituser": "u" + raw,
		"submithost": "h" + raw,
		"runuser":    "r" + raw,
		"command":    "/bin/" + raw,
		"ttyname":    "/dev/" + raw,
		"runargv":    []string{"x", raw},
		"k" + raw:    "v",
		"lines":      int64(24),
	}
	srv, reg := newTestServer(t, testToken)
	registerSample(reg, "s1", "local", info, sessions.LiveStats{SessionDir: "/var/log/" + raw})
	srv.cfg.ExposeSensitiveFields = true
	ts := withTestServer(t, srv)

	decode := func(path string, into any) {
		t.Helper()
		body := authedGet(t, ts.URL+path, testToken)
		if !utf8.Valid(body) || strings.Contains(string(body), "\x5cufffd") {
			t.Errorf("%s holds raw or replaced bytes: %q", path, body)
		}
		if err := json.Unmarshal(body, into); err != nil {
			t.Fatalf("%s is not JSON: %v: %q", path, err, body)
		}
	}

	var list struct{ Sessions []map[string]any }
	decode("/api/v1/sessions", &list)
	if len(list.Sessions) != 1 {
		t.Fatalf("list = %v", list)
	}
	for key, want := range map[string]string{
		"submituser": "u" + text, "submithost": "h" + text, "runuser": "r" + text,
		"command": "/bin/" + text, "ttyname": "/dev/" + text,
	} {
		if got := list.Sessions[0][key]; got != want {
			t.Errorf("list %s = %q, want %q", key, got, want)
		}
	}

	var one struct {
		Info map[string]any
		Live struct {
			SessionDir string `json:"session_dir"`
		}
	}
	decode("/api/v1/sessions/"+apiID(t, reg, "s1"), &one)
	if got, want := one.Info["command"], "/bin/"+text; got != want {
		t.Errorf("info command = %q, want %q", got, want)
	}
	if argv, ok := one.Info["runargv"].([]any); !ok || len(argv) != 2 || argv[1] != text {
		t.Errorf("info runargv = %q", one.Info["runargv"])
	}
	if one.Info["k"+text] != "v" || one.Info["lines"] != float64(24) {
		t.Errorf("info = %v", one.Info)
	}
	if got, want := one.Live.SessionDir, "/var/log/"+text; got != want {
		t.Errorf("session_dir = %q, want %q", got, want)
	}

	// The registry's map is the session's own record and keeps the bytes.
	stored, ok := reg.ByAPIID(apiID(t, reg, "s1"))
	if !ok {
		t.Fatal("session left the registry")
	}
	argv, ok := stored.Info["runargv"].([]string)
	if !ok || argv[1] != raw || stored.Info["command"] != "/bin/"+raw {
		t.Errorf("the registry was changed: %q", stored.Info)
	}
}
