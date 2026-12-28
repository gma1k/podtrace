package profiling

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func manyWorkloads(cgroupID uint64) (events.K8sMetadata, bool) {
	return events.K8sMetadata{Namespace: "shop", WorkloadName: fmt.Sprintf("w%03d", cgroupID)}, true
}

func shortRequests(p *ContinuousProfiler, workloads, total, depth int) {
	const batch = 5000
	for from := 0; from < total; from += batch {
		if from == total/2 {
			p.rotatedAt = p.rotatedAt.Add(-2 * defaultProfileWindow)
		}
		var d oncpu.Drained
		for i := from; i < from+batch; i++ {
			cg, id := uint64(i%workloads+1), uint64(i+1)
			stack := make([]uint64, depth)
			for f := range stack {
				stack[f] = uint64(0x1000 + f)
			}
			d.Samples = append(d.Samples, oncpu.Sample{CgroupID: cg, PID: 1, CorrelationID: id, Stack: stack, Count: 1})
			d.Completions = append(d.Completions, oncpu.Completion{CgroupID: cg, CorrelationID: id, LatencyNS: id * 1000})
		}
		p.IngestOnCPU(d)
	}
}

func TestRequestStacksCostNoMoreHeapThanTheirBudget(t *testing.T) {
	for _, tc := range []struct{ total, depth int }{{250_000, 1}, {60_000, 60}} {
		t.Run(fmt.Sprintf("depth %d", tc.depth), func(t *testing.T) {
			before := liveHeap()
			p := NewContinuousProfiler(nil, manyWorkloads)
			shortRequests(p, 200, tc.total, tc.depth)
			grown := liveHeap() - before
			priced := p.prev.requestBytes + p.cur.requestBytes + p.pendingRequestBytes
			held := priced
			for _, w := range []*profileWindow{p.prev, p.cur} {
				for _, rw := range w.requests {
					held += uint64(cap(rw.latencies)) * 8
				}
			}
			t.Logf("heap %d MiB, priced %d MiB", grown>>20, priced>>20)
			if priced > maxRequestStackBytes {
				t.Errorf("priced %d bytes, budget %d", priced, maxRequestStackBytes)
			}
			if grown > held+(4<<20) {
				t.Errorf("request stacks hold %d MiB of heap, accounted for as %d MiB", grown>>20, held>>20)
			}

			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			_ = p.Snapshot(context.Background())
			runtime.ReadMemStats(&m1)
			allocated := m1.TotalAlloc - m0.TotalAlloc
			t.Logf("snapshot allocated %d MiB", allocated>>20)
			if allocated > maxRequestStackBytes/4 {
				t.Errorf("one snapshot allocated %d MiB to read %d MiB of request stacks", allocated>>20, maxRequestStackBytes>>20)
			}
			runtime.KeepAlive(p)
		})
	}
}
