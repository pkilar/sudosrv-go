// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/elapsed.go
package protocol

import (
	"math"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// A session's elapsed time is the sum of the delays its client sends, and a
// single delay may be larger than a time.Duration holds. Both helpers stop at
// the ends of the range: a clock that wrapped would run backwards, and a commit
// point taken from it would acknowledge the wrong amount of the session.

// DelayDuration returns ts as a duration.
func DelayDuration(ts *pb.TimeSpec) time.Duration {
	const maxSeconds = int64(math.MaxInt64 / time.Second)
	sec := ts.GetTvSec()
	switch {
	case sec > maxSeconds:
		return math.MaxInt64
	case sec < -maxSeconds:
		return math.MinInt64
	}
	return AddDelay(time.Duration(sec)*time.Second, time.Duration(ts.GetTvNsec()))
}

// AddDelay returns the elapsed time after delay.
func AddDelay(elapsed, delay time.Duration) time.Duration {
	switch {
	case delay > 0 && elapsed > math.MaxInt64-delay:
		return math.MaxInt64
	case delay < 0 && elapsed < math.MinInt64-delay:
		return math.MinInt64
	}
	return elapsed + delay
}
