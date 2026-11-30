package workloadmetrics

import (
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

func lockWaitEvent(outcome uint32, waitNS uint64) *events.Event {
	return &events.Event{
		Type:      events.EventDBLockWait,
		TCPState:  outcome | 1<<8,
		LatencyNS: waitNS,
		Target:    "sqlite",
		K8s:       enriched(),
	}
}

func TestLockWaitsAreRecordedByOutcome(t *testing.T) {
	sink, reg := newTestSink(t, 0)
	exportAll(t, sink,
		lockWaitEvent(0, 40_000_000),
		lockWaitEvent(0, 60_000_000),
		lockWaitEvent(1, 5_000_000_000),
		lockWaitEvent(2, 0),
	)

	got := map[string]uint64{}
	sums := map[string]float64{}
	for _, m := range gather(t, reg, "podtrace_workload_db_lock_wait_seconds") {
		labels := labelsOf(m)
		if labels["db_system"] != "sqlite" {
			t.Errorf("db_system = %q, want sqlite", labels["db_system"])
		}
		got[labels["outcome"]] = m.GetHistogram().GetSampleCount()
		sums[labels["outcome"]] = m.GetHistogram().GetSampleSum()
	}
	for outcome, want := range map[string]uint64{"acquired": 2, "busy": 1, "locked": 1} {
		if got[outcome] != want {
			t.Errorf("outcome=%s count = %d, want %d (all: %v)", outcome, got[outcome], want, got)
		}
	}
	if s := sums["acquired"]; s < 0.099 || s > 0.101 {
		t.Errorf("acquired sum = %v, want 0.1s", s)
	}
	if sums["locked"] != 0 {
		t.Errorf("a call that failed at once is recorded at zero, got %v", sums["locked"])
	}
}

func TestKernelPathRecordsLockWaitsByOutcome(t *testing.T) {
	sink, reg := kernelSink(t)
	busy := uint8(1 | 1<<3 | 1<<6)
	acquired := uint8(0 | 1<<3)
	sink.IngestKernel([]kernelagg.Row{
		kernelRow(events.EventDBLockWait, acquired, 140, 3, 300_000_000, 0),
		kernelRow(events.EventDBLockWait, busy, 160, 2, 10_000_000_000, 0),
	})

	got := map[string]uint64{}
	for _, m := range gather(t, reg, "podtrace_workload_db_lock_wait_seconds") {
		labels := labelsOf(m)
		if labels["db_system"] != "sqlite" {
			t.Errorf("db_system = %q, want sqlite from the variant's class slot", labels["db_system"])
		}
		got[labels["outcome"]] = m.GetHistogram().GetSampleCount()
	}
	if got["acquired"] != 3 || got["busy"] != 2 {
		t.Fatalf("counts = %v, want 3 acquired and 2 busy; the kernel path must split the "+
			"same way as the event path or bypass mode hides every give-up", got)
	}
}
