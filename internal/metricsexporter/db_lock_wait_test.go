package metricsexporter

import (
	"slices"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestLegacyLockWaitHistogramSplitsByOutcome(t *testing.T) {
	ctx := map[string]interface{}{"namespace": "lock-wait-ns"}
	HandleEventWithContext(&events.Event{Type: events.EventDBLockWait, TCPState: 1 << 8, LatencyNS: 30_000_000, ProcessName: "worker"}, ctx)
	HandleEventWithContext(&events.Event{Type: events.EventDBLockWait, TCPState: 1<<8 | 1, Error: 5, ProcessName: "worker"}, ctx)

	outcomes := labelValues(t, dbLockWaitHistogram, "outcome", "lock-wait-ns")
	slices.Sort(outcomes)
	if !slices.Equal(outcomes, []string{"acquired", "busy"}) {
		t.Fatalf("outcomes = %q, want acquired and busy", outcomes)
	}
	for _, system := range labelValues(t, dbLockWaitHistogram, "db_system", "lock-wait-ns") {
		if system != "sqlite" {
			t.Errorf("db_system = %q, want sqlite", system)
		}
	}
}
