// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"encoding/hex"
	"strings"
	"testing"

	"uuid"
)

// The API's name for a session is random, so it says nothing of the registry
// key, the UUID or the log_id, and only it looks the session up.
func TestRegistryNamesSessionsByAnIdentifierOfItsOwn(t *testing.T) {
	r := NewRegistry()
	id := uuid.NewV4()
	given := r.Register(SessionInfo{SessionID: id.String(), APIID: "chosen", SessionUUID: id, ServerLogID: "log-id"})

	if raw, err := hex.DecodeString(given); err != nil || len(raw) != 16 {
		t.Fatalf("APIID = %q, want 128 bits in hex", given)
	}
	if given == strings.ReplaceAll(id.String(), "-", "") {
		t.Errorf("APIID %q is the session's UUID", given)
	}
	if got, ok := r.ByAPIID(given); !ok || got.SessionID != id.String() || got.APIID != given {
		t.Errorf("ByAPIID = %+v, %v", got, ok)
	}
	for _, other := range []string{id.String(), strings.ReplaceAll(id.String(), "-", ""), "log-id", "chosen", ""} {
		if got, ok := r.ByAPIID(other); ok {
			t.Errorf("ByAPIID(%q) = %+v, want nothing", other, got)
		}
	}
}

// Sessions never share an identifier, a resumed one and its original included.
func TestRegistryIdentifiersAreNeverShared(t *testing.T) {
	r := NewRegistry()
	id := uuid.NewV4()
	seen := make(map[string]bool)
	for _, key := range []string{id.String(), "log-id"} {
		for range 1000 {
			// Registering under a key again is a new session.
			given := r.Register(SessionInfo{SessionID: key, SessionUUID: id})
			if seen[given] {
				t.Fatalf("APIID %q given twice", given)
			}
			seen[given] = true
		}
	}
	listed := r.Snapshot()
	if len(listed) != 2 || listed[0].APIID == listed[1].APIID {
		t.Errorf("listed %+v, want two sessions named apart", listed)
	}
}

func TestRegistryGivesNoIdentifierToWhatItDoesNotHold(t *testing.T) {
	var none *Registry
	if got := none.Register(SessionInfo{SessionID: "x"}); got != "" {
		t.Errorf("nil registry: APIID = %q", got)
	}
	if got := NewRegistry().Register(SessionInfo{}); got != "" {
		t.Errorf("session without a key: APIID = %q", got)
	}
}
