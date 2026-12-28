// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sudosrv/internal/config"
	"sudosrv/internal/relay"
	"testing"
)

func TestRelayEndpointReportsJournalCounts(t *testing.T) {
	const token = testToken
	srv, _ := newTestServer(t, token)
	url := withTestServer(t, srv).URL

	dir := t.TempDir()
	for _, name := range []string{
		"a.log", "b.log.rejected", "c.log.incomplete", "d.log.incomplete",
		"e.log.failed", "f.log.failed", "g.log.failed",
		"h.log.cut1", "h.log.cut2", "i.log.cut1", "j.log.cut1", "not-a-copy.log.cutx",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	if _, err := relay.ScanOrphans(&config.RelayConfig{RelayCacheDirectory: dir}); err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}

	var got map[string]int64
	if err := json.Unmarshal(authedGet(t, url+"/api/v1/relay", token), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := map[string]int64{
		"journals_waiting":    1,
		"journals_rejected":   1,
		"journals_incomplete": 2,
		"journals_failed":     3,
		"journals_cut":        4,
	}
	if !maps.Equal(got, want) {
		t.Errorf("relay status = %v, want %v", got, want)
	}

	// The session list keeps the shape it had.
	var list map[string]any
	if err := json.Unmarshal(authedGet(t, url+"/api/v1/sessions", token), &list); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if keys := slices.Sorted(maps.Keys(list)); !slices.Equal(keys, []string{"count", "sessions"}) {
		t.Errorf("session list keys = %v", keys)
	}
}

func TestRelayEndpointNeedsTheToken(t *testing.T) {
	srv, _ := newTestServer(t, testToken)
	for name, auth := range map[string]string{"none": "", "wrong": "Bearer nope"} {
		t.Run(name, func(t *testing.T) {
			rec := serve(t, srv, http.MethodGet, "/api/v1/relay", auth)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", rec.Code)
			}
			assertNoSessionData(t, rec)
		})
	}
}
