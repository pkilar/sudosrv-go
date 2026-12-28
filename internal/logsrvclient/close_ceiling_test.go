// SPDX-License-Identifier: Apache-2.0
package logsrvclient

import (
	"testing"
	"time"
)

func TestCloseWaitCeiling(t *testing.T) {
	for name, c := range map[string]struct {
		timeout time.Duration
		records int64
		want    time.Duration
	}{
		"few records keep their budget":         {timeout: 30 * time.Second, records: 10, want: 31 * time.Second},
		"10,000 records stop at the ceiling":    {timeout: 30 * time.Second, records: 10_000, want: closeWaitCeiling},
		"a longer response_timeout is honoured": {timeout: 10 * time.Minute, records: 10_000, want: 10 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			before := time.Now()
			p := newPatience(nil, c.timeout, c.records, closeCeiling(t.Context()))
			after := time.Now()
			if p.deadline.Before(before.Add(c.want)) || p.deadline.After(after.Add(c.want)) {
				t.Errorf("deadline = %v from now, want %v", p.deadline.Sub(before), c.want)
			}
		})
	}
}
