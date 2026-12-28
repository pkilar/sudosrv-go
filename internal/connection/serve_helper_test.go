// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/serve_helper_test.go

package connection

import "testing"

// serve runs handler on a goroutine of its own and holds the test until it has
// returned. A handler left running counts its session down, in the counters that
// are the whole process's, under whichever test comes next.
func serve(t *testing.T, handler *Handler) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.Handle()
	}()
	t.Cleanup(func() {
		// Ends a handler that the test has not: it may be reading or writing.
		_ = handler.conn.Close()
		<-done
	})
}
