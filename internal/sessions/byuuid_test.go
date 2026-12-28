// SPDX-License-Identifier: Apache-2.0
// Filename: internal/sessions/byuuid_test.go
package sessions

import (
	"testing"
	"time"

	"uuid"
)

func TestRegistryByUUID(t *testing.T) {
	r := NewRegistry()
	id := uuid.NewV4()
	at := time.Unix(1000, 0)
	r.Register(SessionInfo{SessionID: id.String(), SessionUUID: id, ServerLogID: "log-id", StartedAt: at})

	if got, ok := r.ByUUID(id.String()); !ok || got.SessionID != id.String() {
		t.Errorf("ByUUID = %+v, %v", got, ok)
	}
	for _, other := range []string{"log-id", "", uuid.NewV4().String()} {
		if got, ok := r.ByUUID(other); ok {
			t.Errorf("ByUUID(%q) = %+v, want nothing", other, got)
		}
	}
	// A resumed session is keyed by its log_id while the original is listed.
	r.Register(SessionInfo{SessionID: "log-id", SessionUUID: id, StartedAt: at.Add(time.Second)})
	if got, ok := r.ByUUID(id.String()); !ok || got.SessionID != "log-id" {
		t.Errorf("ByUUID = %+v, %v, want the newer session", got, ok)
	}
}
