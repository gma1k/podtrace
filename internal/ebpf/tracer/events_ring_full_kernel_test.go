//go:build bpf_loadtest && linux

package tracer

import (
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/safeconv"
)

func TestKernelAFullEventsRingIsCountedAsRingFull(t *testing.T) {
	orig := config.RingBufferSizeKB
	config.RingBufferSizeKB = 4
	t.Cleanup(func() { config.RingBufferSizeKB = orig })
	w := newFSWorker(t, "ring-full")
	tr := aggBudgetTracer(t, 0, w)
	if err := tr.SetKernelAggregationMode(kernelagg.ModeOff); err != nil {
		t.Fatal(err)
	}
	var reported uint64
	tr.SetDropReporter(func(reason string, n int) {
		if reason == eventsRingFullReason {
			reported += safeconv.IntToUint64(n)
		}
	})

	const sends = 2000
	runInCgroup(t, w.cgroup, "TestKernelDNSSprayWorker", dnsSprayWorkerCount+"=2000", dnsSprayWorkerFirst+"=1")
	tr.pollEventsRingDrops()

	if reported < sends/2 {
		t.Errorf("%d records reported lost to a full ring, want most of the %d sends nobody read", reported, sends)
	}
	before := reported
	tr.pollEventsRingDrops()
	if reported != before {
		t.Errorf("a second poll reported %d more drops with nothing sent", reported-before)
	}
}
