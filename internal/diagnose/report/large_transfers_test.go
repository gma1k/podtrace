package report

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestLargeUDPAndHTTPTransfersReachTheReportTotals(t *testing.T) {
	const large = 64 << 20
	evs := []*events.Event{{Bytes: large}, {Bytes: 100}, {}}
	if _, _, _, total, peak := analyzeUDPEvents(evs); total != large+100 || peak != large {
		t.Errorf("UDP total = %d, peak = %d, want %d and %d", total, peak, large+100, large)
	}
	if _, _, total := analyzeHTTPEvents(evs); total != large+100 {
		t.Errorf("HTTP total = %d, want %d", total, large+100)
	}
}
