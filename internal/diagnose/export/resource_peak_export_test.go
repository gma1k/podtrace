package export

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
	"github.com/gma1k/podtrace/internal/events"
)

type totalsDiagnostician struct {
	mockDiagnostician
	totals analyzer.SignalTotals
}

func (d *totalsDiagnostician) SignalTotals() analyzer.SignalTotals { return d.totals }

func TestExportedIssuesTakeTheResourcePeakFromTheTotals(t *testing.T) {
	d := &totalsDiagnostician{
		mockDiagnostician: mockDiagnostician{startTime: time.Now(), endTime: time.Now().Add(time.Second), errorRateThreshold: 10, rttSpikeThreshold: 100},
		totals:            analyzer.SignalTotalsOf([]*events.Event{{Type: events.EventResourceLimit, TCPState: 0, Error: 93}}),
	}
	data := ExportJSON(d)
	if len(data.PotentialIssues) != 1 || !strings.Contains(data.PotentialIssues[0], "CPU - 93% utilization") {
		t.Fatalf("issues = %v", data.PotentialIssues)
	}
}
