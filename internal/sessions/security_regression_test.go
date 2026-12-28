// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"sync"
	"testing"

	"uuid"
)

// Pins the registry's locking on every accessor, log-ID index included. An
// unlocked map read concurrent with a write is a fatal error in Go, so an API
// client polling during session churn could crash the daemon.
func TestRegistry_ConcurrentAccessWithLogIDIndex(t *testing.T) {
	r := NewRegistry()
	const workers, rounds = 8, 100

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		id := uuid.NewV4().String()
		info := SessionInfo{SessionID: id, ServerLogID: "log-" + id, Info: map[string]any{"command": "/bin/id"}}
		wg.Go(func() {
			<-start
			for range rounds {
				r.Register(info)
				r.Deregister(info.SessionID)
			}
		})
		// Each accessor gets its own goroutine so a lock missing from one is
		// not masked by the happens-before edge another one creates.
		wg.Go(func() {
			<-start
			for range rounds {
				_, _ = r.Get(info.SessionID)
			}
		})
		wg.Go(func() {
			<-start
			for range rounds {
				_, _ = r.Get(info.ServerLogID)
			}
		})
		wg.Go(func() {
			<-start
			for range rounds {
				_ = r.Snapshot()
			}
		})
		wg.Go(func() {
			<-start
			for range rounds {
				_ = r.Len()
			}
		})
	}
	close(start)
	wg.Wait()

	if r.Len() != 0 || len(r.byLogID) != 0 {
		t.Errorf("after balanced churn: %d sessions, %d log-ID index entries, want none", r.Len(), len(r.byLogID))
	}
}

// Pins that Snapshot hands out records by value, so an API handler cannot
// rewrite the registry through them. (The Info map is deliberately shared and
// documented as read-only; the API package copies it.)
func TestRegistry_SnapshotElementsAreCopies(t *testing.T) {
	r := NewRegistry()
	info := newInfo(t, "local")
	info.RemoteAddr = "10.0.0.5:1"
	r.Register(info)

	r.Snapshot()[0].RemoteAddr = "forged"

	if got, _ := r.Get(info.SessionID); got.RemoteAddr != "10.0.0.5:1" {
		t.Errorf("RemoteAddr = %q: a Snapshot element aliases the registry record", got.RemoteAddr)
	}
}
