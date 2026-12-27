// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"sync"
	"testing"
)

func TestConnectionPanicsCounter(t *testing.T) {
	m := newMetrics()

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(m.IncrementConnectionPanics)
	}
	wg.Wait()
	if got := m.GetConnectionPanics(); got != 50 {
		t.Errorf("GetConnectionPanics() = %d, want 50", got)
	}

	m.Reset()
	if got := m.GetConnectionPanics(); got != 0 {
		t.Errorf("GetConnectionPanics() after Reset = %d, want 0", got)
	}
}
