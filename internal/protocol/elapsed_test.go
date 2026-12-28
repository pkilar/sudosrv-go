package protocol

import (
	"math"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

func TestDelayDurationSaturates(t *testing.T) {
	tests := []struct {
		name string
		in   *pb.TimeSpec
		want time.Duration
	}{
		{"none", nil, 0},
		{"ordinary", &pb.TimeSpec{TvSec: 2, TvNsec: 3}, 2*time.Second + 3},
		{"last that fits", &pb.TimeSpec{TvSec: 9223372036, TvNsec: 854775807}, math.MaxInt64},
		{"one nanosecond more", &pb.TimeSpec{TvSec: 9223372036, TvNsec: 854775808}, math.MaxInt64},
		{"seconds that would wrap", &pb.TimeSpec{TvSec: 1 << 62}, math.MaxInt64},
		{"most seconds", &pb.TimeSpec{TvSec: math.MaxInt64, TvNsec: 999999999}, math.MaxInt64},
		{"negative", &pb.TimeSpec{TvSec: -2}, -2 * time.Second},
		{"least", &pb.TimeSpec{TvSec: math.MinInt64, TvNsec: -999999999}, math.MinInt64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DelayDuration(tc.in); got != tc.want {
				t.Errorf("DelayDuration(%v) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestAddDelaySaturates(t *testing.T) {
	tests := []struct {
		name                 string
		elapsed, delay, want time.Duration
	}{
		{"ordinary", 2, 3, 5},
		{"reaches the end", math.MaxInt64 - 3, 3, math.MaxInt64},
		{"passes the end", math.MaxInt64 - 3, 4, math.MaxInt64},
		{"stays at the end", math.MaxInt64, math.MaxInt64, math.MaxInt64},
		{"backwards", 5, -3, 2},
		{"passes the other end", math.MinInt64 + 1, -2, math.MinInt64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := AddDelay(tc.elapsed, tc.delay); got != tc.want {
				t.Errorf("AddDelay(%d, %d) = %d, want %d", tc.elapsed, tc.delay, got, tc.want)
			}
		})
	}
}
