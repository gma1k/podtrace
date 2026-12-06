package profiling

import (
	"fmt"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

type stackBytes struct {
	workload, request, pending uint64
}

func recountStackBytes(t *testing.T, p *ContinuousProfiler) stackBytes {
	t.Helper()
	var got stackBytes
	for _, w := range []*profileWindow{p.prev, p.cur} {
		var workload, request uint64
		for _, ws := range w.workloads {
			for s := range ws.stacks {
				workload += stackEntryCost(s)
			}
		}
		for key, rw := range w.requests {
			var window uint64
			for _, sr := range rw.sampled {
				for s := range sr.stacks {
					window += stackEntryCost(s)
				}
			}
			if window != rw.stackBytes {
				t.Fatalf("%v: request window counts %d bytes, holds %d", key, rw.stackBytes, window)
			}
			request += window
		}
		if workload != w.workloadStackBytes || request != w.requestStackBytes {
			t.Fatalf("window counts %d/%d bytes, holds %d/%d", w.workloadStackBytes, w.requestStackBytes, workload, request)
		}
		got.workload += workload
		got.request += request
	}
	for _, pr := range p.pending {
		for s := range pr.stacks {
			got.pending += stackEntryCost(s)
		}
	}
	if got.pending != p.pendingStackBytes {
		t.Fatalf("pending counts %d bytes, holds %d", p.pendingStackBytes, got.pending)
	}
	return got
}

func namespacedLookup(cgroupID uint64) (events.K8sMetadata, bool) {
	if cgroupID >= 5000 {
		return events.K8sMetadata{Namespace: "quiet", WorkloadName: fmt.Sprintf("q%d", cgroupID)}, true
	}
	return events.K8sMetadata{Namespace: "hog", WorkloadName: fmt.Sprintf("w%03d", cgroupID)}, true
}

func TestStackByteCountsFollowEveryWayStacksComeAndGo(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), namespacedLookup)
	start := time.Now()
	p.now = func() time.Time { return start }

	var d oncpu.Drained
	for i := uint64(1); i <= maxSampledRequestsPerWorkload+10; i++ {
		d.Samples = append(d.Samples, sampleFor(i, 0x1000+i, 1))
		d.Completions = append(d.Completions, done(i, i))
	}
	d.Samples = append(d.Samples, sampleFor(999_999, 0x100, 2))
	p.IngestOnCPU(d)
	recountStackBytes(t, p)

	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sampleFor(5, 0x5000, 1)}})
	recountStackBytes(t, p)

	for i := 0; i < pendingRequestDrains; i++ {
		p.IngestOnCPU(oncpu.Drained{})
	}
	if got := recountStackBytes(t, p); got.pending != 0 || len(p.pending) != 0 {
		t.Fatalf("pending = %d requests, %d bytes after they aged out", len(p.pending), got.pending)
	}

	p.now = func() time.Time { return start.Add(defaultProfileWindow) }
	p.IngestOnCPU(oncpu.Drained{})
	recountStackBytes(t, p)
	p.now = func() time.Time { return start.Add(2 * defaultProfileWindow) }
	p.IngestOnCPU(oncpu.Drained{})
	if got := recountStackBytes(t, p); got != (stackBytes{}) {
		t.Fatalf("bytes = %+v two windows on, want none", got)
	}
}

func TestEvictingAWorkloadReleasesItsStacksAndRequestWindow(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), namespacedLookup)
	var d oncpu.Drained
	for cg := uint64(0); cg < maxProfiledWorkloads; cg++ {
		count := uint64(2)
		if cg == 42 {
			count = 1
		}
		d.Samples = append(d.Samples, oncpu.Sample{CgroupID: cg, PID: 1, CorrelationID: cg + 1, Stack: []uint64{0x100 + cg}, Count: count})
		d.Completions = append(d.Completions, oncpu.Completion{CgroupID: cg, CorrelationID: cg + 1, LatencyNS: 1e6})
	}
	p.IngestOnCPU(d)
	evicted := WorkloadKey{Namespace: "hog", Workload: "w042"}
	if rw := p.cur.requests[evicted]; rw == nil || rw.stackBytes == 0 {
		t.Fatalf("precondition: w042 request window = %+v", rw)
	}

	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{{CgroupID: 5000, PID: 9, Stack: []uint64{0x900}, Count: 1}}})
	if _, ok := p.cur.workloads[evicted]; ok {
		t.Fatal("w042 is still tracked")
	}
	if _, ok := p.cur.requests[evicted]; ok {
		t.Fatal("w042 kept its request window")
	}
	recountStackBytes(t, p)
}

func TestANewStackPastTheWorkloadByteBudgetIsDropped(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	exportSamples(t, p, schedSample("shop", "checkout", 1, 0x100))
	p.prev.workloadStackBytes = maxWorkloadStackBytes - p.cur.workloadStackBytes

	exportSamples(t, p,
		schedSample("shop", "checkout", 1, 0x200),
		schedSample("shop", "checkout", 1, 0x100),
	)
	ws := p.cur.workloads[WorkloadKey{Namespace: "shop", Workload: "checkout"}]
	if len(ws.stacks) != 1 || ws.samples != 3 {
		t.Fatalf("stacks = %d, samples = %d; want the new stack refused and every sample counted", len(ws.stacks), ws.samples)
	}
	if p.Dropped() != 1 {
		t.Fatalf("dropped = %d, want the refused stack's sample", p.Dropped())
	}
	for s, c := range ws.stacks {
		if c != 2 || s.stackFrames()[0].addr != 0x100 {
			t.Fatalf("kept stack %v counted %d, want the known stack still counting", s.stackFrames(), c)
		}
	}
}

func TestANewRequestStackPastTheRequestByteBudgetIsDropped(t *testing.T) {
	p := onCPUProfiler()
	p.IngestOnCPU(oncpu.Drained{})
	p.prev.requestStackBytes = maxRequestStackBytes
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sampleFor(1, 0x100, 3)}})
	if pr := p.pending[requestKey{cgroupID: 7, correlationID: 1}]; pr == nil || len(pr.stacks) != 0 {
		t.Fatalf("pending = %+v, want the request waiting with no stack kept", pr)
	}
	if p.Dropped() != 3 || p.pendingStackBytes != 0 {
		t.Fatalf("dropped = %d, pending bytes = %d; want 3 samples refused", p.Dropped(), p.pendingStackBytes)
	}
}

func TestRequestWindowsOfUntrackedWorkloadsAreBounded(t *testing.T) {
	p := onCPUProfiler()
	p.IngestOnCPU(oncpu.Drained{})
	for i := 0; i < maxProfiledWorkloads; i++ {
		p.cur.requests[WorkloadKey{Namespace: "other", Workload: fmt.Sprint(i)}] = &requestWindow{sampled: map[requestKey]*sampledRequest{}}
	}
	untracked := WorkloadKey{Namespace: "shop", Workload: "checkout"}

	p.IngestOnCPU(oncpu.Drained{Completions: []oncpu.Completion{done(1, 5)}})
	if _, ok := p.cur.requests[untracked]; ok {
		t.Fatal("a workload past the bound got a request window")
	}

	stack, _ := newStackKey(1, 7, []uint64{0x100})
	rk := requestKey{cgroupID: 7, correlationID: 2}
	p.pending[rk] = &pendingRequest{workload: untracked, stacks: map[stackKey]int{stack: 4}}
	p.pendingStackBytes = stackEntryCost(stack)
	p.completeLocked(untracked, rk, 1e6)
	if len(p.pending) != 0 || p.pendingStackBytes != 0 || p.Dropped() != 4 {
		t.Fatalf("pending = %d, bytes = %d, dropped = %d; want the waiting samples dropped", len(p.pending), p.pendingStackBytes, p.Dropped())
	}

	p.finished[requestKey{cgroupID: 7, correlationID: 3}] = completion{workload: untracked, latencyNS: 1e6}
	p.attributeLocked(untracked, requestKey{cgroupID: 7, correlationID: 3}, stack, 2)
	if p.Dropped() != 6 {
		t.Fatalf("dropped = %d, want a late sample of a refused window dropped", p.Dropped())
	}

	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sampleFor(4, 0x100, 1)}, Completions: []oncpu.Completion{done(4, 5)}})
	if rw := p.cur.requests[untracked]; rw == nil || len(rw.sampled) != 1 {
		t.Fatalf("request window = %+v, want a tracked workload to get one past the bound", rw)
	}
}

func TestARequestStackAlreadyKeptGoesOnCountingAtNoCost(t *testing.T) {
	p := onCPUProfiler()
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sampleFor(1, 0x100, 2)}})
	bytes := p.pendingStackBytes
	p.prev.requestStackBytes = maxRequestStackBytes
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sampleFor(1, 0x100, 3)}})
	pr := p.pending[requestKey{cgroupID: 7, correlationID: 1}]
	if len(pr.stacks) != 1 || p.pendingStackBytes != bytes || p.Dropped() != 0 {
		t.Fatalf("stacks = %v, bytes %d -> %d, dropped %d; want the known stack counted past the budget", pr.stacks, bytes, p.pendingStackBytes, p.Dropped())
	}
	for _, c := range pr.stacks {
		if c != 5 {
			t.Fatalf("count = %d, want 5", c)
		}
	}
}
