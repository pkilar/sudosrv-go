// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"sync"
	"testing"
)

func TestBackgroundPanicsCounter(t *testing.T) {
	m := newMetrics()

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(m.IncrementBackgroundPanics)
	}
	wg.Wait()
	if got := m.GetBackgroundPanics(); got != 50 {
		t.Errorf("GetBackgroundPanics() = %d, want 50", got)
	}
	if got := m.GetConnectionPanics(); got != 0 {
		t.Errorf("GetConnectionPanics() = %d, want 0: the two are counted apart", got)
	}

	m.Reset()
	if got := m.GetBackgroundPanics(); got != 0 {
		t.Errorf("GetBackgroundPanics() after Reset = %d, want 0", got)
	}
}
