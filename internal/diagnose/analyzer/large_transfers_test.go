package analyzer

import (
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

const largeTransfer = 64 << 20

func TestLargeTransfersReachTheByteTotals(t *testing.T) {
	original := config.MaxBytesForBandwidth
	t.Cleanup(func() { config.MaxBytesForBandwidth = original })
	sends := []*events.Event{{Type: events.EventTCPSend, Bytes: largeTransfer}, {Type: events.EventTCPSend, Bytes: 100}}
	writes := []*events.Event{{Type: events.EventWrite, Bytes: largeTransfer}, {Type: events.EventWrite, Bytes: 100}}

	for _, tc := range []struct {
		limit int64
		want  uint64
	}{
		{config.DefaultMaxBytesForBandwidth, largeTransfer + 100},
		{largeTransfer, 100},
	} {
		config.MaxBytesForBandwidth = tc.limit
		if _, _, _, _, _, _, _, total, _, _ := AnalyzeTCP(sends, 100); total != tc.want {
			t.Errorf("limit %d: TCP total = %d, want %d", tc.limit, total, tc.want)
		}
		if got := AnalyzeFSWithKernelCounts(writes, nil, 10).TotalBytes; got != tc.want {
			t.Errorf("limit %d: filesystem total = %d, want %d", tc.limit, got, tc.want)
		}
		totals := FSEventTotals{}
		for _, e := range writes {
			totals.Add(e, 10)
		}
		if got := totals[FSEventKey{Type: events.EventWrite}].Bytes; got != tc.want {
			t.Errorf("limit %d: filesystem event total = %d, want %d", tc.limit, got, tc.want)
		}
	}
}
