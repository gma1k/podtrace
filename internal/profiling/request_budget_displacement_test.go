package profiling

import (
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
)

func finishedRequest(cgroup, id, latency, addr uint64) oncpu.Drained {
	return oncpu.Drained{
		Samples:     []oncpu.Sample{{CgroupID: cgroup, PID: 1, CorrelationID: id, Stack: []uint64{addr}, Count: 2}},
		Completions: []oncpu.Completion{{CgroupID: cgroup, CorrelationID: id, LatencyNS: latency}},
	}
}

func fillWindow(p *ContinuousProfiler) {
	p.cur.requestBytes = maxWindowRequestBytes
}

func windowOf(p *ContinuousProfiler, workload string) *requestWindow {
	return p.cur.requests[WorkloadKey{Namespace: "shop", Workload: workload}]
}

func TestAFullByteBudgetKeepsTheSlowestRequests(t *testing.T) {
	p := NewContinuousProfiler(nil, manyWorkloads)
	p.IngestOnCPU(finishedRequest(1, 1, 10, 0x100))
	p.IngestOnCPU(finishedRequest(1, 2, 20, 0x100))
	fillWindow(p)
	p.IngestOnCPU(finishedRequest(1, 3, 5, 0x100))
	p.IngestOnCPU(finishedRequest(1, 4, 99, 0x100))

	rw := windowOf(p, "w001")
	kept := map[uint64]bool{}
	for rk := range rw.sampled {
		kept[rk.correlationID] = true
	}
	if len(kept) != 2 || !kept[2] || !kept[4] {
		t.Fatalf("kept %v, want the two slowest", kept)
	}
	if rw.displacedSamples != 4 || p.Dropped() != 0 {
		t.Fatalf("displaced = %d, dropped = %d; want both faster requests' samples displaced", rw.displacedSamples, p.Dropped())
	}
	if p.cur.requestBytes != maxWindowRequestBytes {
		t.Fatalf("bytes = %d, want the budget still full", p.cur.requestBytes)
	}
}

func TestAWorkloadWithNothingKeptTakesRoomFromTheHeaviest(t *testing.T) {
	p := NewContinuousProfiler(nil, manyWorkloads)
	for id := uint64(1); id <= 5; id++ {
		p.IngestOnCPU(finishedRequest(1, id, 1000+id, 0x100))
	}
	fillWindow(p)
	p.IngestOnCPU(finishedRequest(2, 50, 1, 0x200))

	if hog, quiet := windowOf(p, "w001"), windowOf(p, "w002"); len(hog.sampled) != 4 || len(quiet.sampled) != 1 {
		t.Fatalf("hog keeps %d, quiet %d; want one request moved to the workload that had none", len(hog.sampled), len(quiet.sampled))
	}
}

func TestALateStackThatDoesNotFitIsDropped(t *testing.T) {
	p := NewContinuousProfiler(nil, manyWorkloads)
	p.IngestOnCPU(finishedRequest(1, 1, 10, 0x100))
	fillWindow(p)
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 1, PID: 1, CorrelationID: 1, Stack: []uint64{0x100}, Count: 1},
		{CgroupID: 1, PID: 1, CorrelationID: 1, Stack: []uint64{0x300}, Count: 7},
	}})
	sr := windowOf(p, "w001").sampled[requestKey{cgroupID: 1, correlationID: 1}]
	if len(sr.stacks) != 1 || sr.stacks[0].count != 3 || p.Dropped() != 7 {
		t.Fatalf("stacks = %+v, dropped = %d; want the known stack counted and the new one dropped", sr.stacks, p.Dropped())
	}
}

func TestAFullPreviousWindowLeavesTheNextItsOwnBudget(t *testing.T) {
	p := NewContinuousProfiler(nil, manyWorkloads)
	p.IngestOnCPU(oncpu.Drained{})
	p.prev.requestBytes = maxWindowRequestBytes
	p.IngestOnCPU(finishedRequest(1, 1, 10, 0x100))
	if rw := windowOf(p, "w001"); rw == nil || len(rw.sampled) != 1 {
		t.Fatalf("window = %+v, want the request kept", rw)
	}
}
