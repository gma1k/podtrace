package config

import (
	"math"
	"testing"
)

func TestEveryTransferCountsUnlessALowerLimitIsSet(t *testing.T) {
	original := MaxBytesForBandwidth
	t.Cleanup(func() { MaxBytesForBandwidth = original })
	for _, tc := range []struct {
		limit int64
		bytes uint64
		want  bool
	}{
		{DefaultMaxBytesForBandwidth, 0, false},
		{DefaultMaxBytesForBandwidth, 1, true},
		{DefaultMaxBytesForBandwidth, math.MaxInt32, true},
		{DefaultMaxBytesForBandwidth, 1 << 62, false},
		{1000, 0, false},
		{1000, 999, true},
		{1000, 1000, false},
	} {
		MaxBytesForBandwidth = tc.limit
		if got := CountsTowardBandwidth(tc.bytes); got != tc.want {
			t.Errorf("limit %d, %d bytes: counts = %v, want %v", tc.limit, tc.bytes, got, tc.want)
		}
	}
}
