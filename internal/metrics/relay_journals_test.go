// SPDX-License-Identifier: Apache-2.0

package metrics

import "testing"

func TestRelayJournalLevelsAreSetAndReset(t *testing.T) {
	m := newMetrics()
	read := func() [4]int64 {
		return [4]int64{
			m.GetRelayJournalsWaiting(), m.GetRelayJournalsRejected(),
			m.GetRelayJournalsIncomplete(), m.GetRelayJournalsFailed(),
		}
	}
	m.SetRelayJournals(9, 9, 9, 9)
	m.SetRelayJournals(1, 2, 3, 4) // a level replaces the one before
	if got := read(); got != [4]int64{1, 2, 3, 4} {
		t.Errorf("levels = %v, want [1 2 3 4]", got)
	}
	m.Reset()
	if got := read(); got != [4]int64{} {
		t.Errorf("levels after Reset = %v, want zero", got)
	}
}
