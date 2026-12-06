package profiling

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/clock"
	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

type originRecorder struct {
	mu      sync.Mutex
	origins []stacktrace.Origin
	reused  map[uint64]bool
}

func (r *originRecorder) ResolveFrame(_ context.Context, origin stacktrace.Origin, addr uint64) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.origins = append(r.origins, origin)
	if r.reused[origin.CgroupID] {
		return fmt.Sprintf("0x%x", addr)
	}
	return fmt.Sprintf("cg%d_%x", origin.CgroupID, addr)
}

func (r *originRecorder) seen() []stacktrace.Origin {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]stacktrace.Origin(nil), r.origins...)
}

func schedSampleIn(cgroupID, at uint64, pid uint32, stack ...uint64) *events.Event {
	e := schedSample("shop", "checkout", pid, stack...)
	e.CgroupID = cgroupID
	e.Timestamp = at
	return e
}

func TestASchedSwitchFrameIsResolvedAsOfItsLatestCapture(t *testing.T) {
	r := &originRecorder{}
	p := NewContinuousProfiler(namingFactory(r), nil)
	if err := p.Export(context.Background(), []*events.Event{
		schedSampleIn(42, 2_000, 7, 0x100),
		schedSampleIn(42, 1_000, 7, 0x100),
	}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	p.Snapshot(context.Background())

	want := stacktrace.Origin{PID: 7, CgroupID: 42, AtNS: 2_000}
	got := r.seen()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("origins = %+v, want only %+v", got, want)
	}
}

func TestAnOnCPUFrameIsResolvedAsOfTheDrain(t *testing.T) {
	r := &originRecorder{}
	p := NewContinuousProfiler(namingFactory(r), cgroupLookup(map[uint64]string{7: "checkout"}))
	drained := time.Now()
	p.now = func() time.Time { return drained }
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{{CgroupID: 7, PID: 1, Stack: []uint64{0x100}, Count: 1}}})
	p.Snapshot(context.Background())

	want := stacktrace.Origin{PID: 1, CgroupID: 7, AtNS: clock.WallToBPFTimestamp(drained)}
	got := r.seen()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("origins = %+v, want only %+v", got, want)
	}
}

func TestOnePidInTwoCgroupsKeepsTwoStacks(t *testing.T) {
	r := &originRecorder{reused: map[uint64]bool{7: true}}
	p := NewContinuousProfiler(namingFactory(r), cgroupLookup(map[uint64]string{7: "checkout", 9: "checkout"}))
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 1, Stack: []uint64{0x100}, Count: 3},
		{CgroupID: 9, PID: 1, Stack: []uint64{0x100}, Count: 1},
	}})

	all := p.Stacks(context.Background(), StackSelection{})
	if len(all) != 1 || len(all[0].Stacks) != 2 {
		t.Fatalf("stacks = %+v, want one workload with two stacks", all)
	}
	got := all[0].Stacks
	if got[0].Frames[0] != "0x100" || got[0].Count != 3 || got[1].Frames[0] != "cg9_100" || got[1].Count != 1 {
		t.Fatalf("stacks = %+v, want the reused pid's frame raw and the live one named", got)
	}
}

func TestACaptureFromThePreviousWindowStillVouchesForItsFrames(t *testing.T) {
	r := &originRecorder{}
	p := NewContinuousProfiler(namingFactory(r), nil)
	now := time.Now()
	p.now = func() time.Time { return now }
	if err := p.Export(context.Background(), []*events.Event{schedSampleIn(42, 5_000, 7, 0x100)}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	now = now.Add(defaultProfileWindow + time.Second)
	if err := p.Export(context.Background(), []*events.Event{schedSampleIn(42, 3_000, 7, 0x200)}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	p.Snapshot(context.Background())

	for _, o := range r.seen() {
		if o != (stacktrace.Origin{PID: 7, CgroupID: 42, AtNS: 5_000}) {
			t.Fatalf("origin = %+v, want the latest capture over both windows", o)
		}
	}
}

func TestACorrelatedFrameIsResolvedWithItsCaptureOrigin(t *testing.T) {
	now := clock.WallToBPFTimestamp(time.Now())
	evts := []*events.Event{
		{Type: events.EventTCPSend, LatencyNS: 500_000_000, PID: 4, Timestamp: now},
		{Type: events.EventSchedSwitch, PID: 4, CgroupID: 11, LatencyNS: 1_000, Timestamp: now, Stack: []uint64{0x1100}},
		{Type: events.EventSchedSwitch, PID: 4, CgroupID: 12, LatencyNS: 1_000, Timestamp: now + 1, Stack: []uint64{0x1100}},
	}
	r := &originRecorder{reused: map[uint64]bool{11: true}}
	cr := Correlate(context.Background(), evts, nil, nil, 100.0, r)

	names := map[string]bool{}
	for _, f := range cr.HotFrames {
		names[f.Frame] = true
	}
	if len(cr.HotFrames) != 2 || !names["0x1100"] || !names["cg12_1100"] {
		t.Fatalf("hot frames = %+v, want the reused pid's frame raw beside the live one", cr.HotFrames)
	}
	want := map[stacktrace.Origin]bool{
		{PID: 4, CgroupID: 11, AtNS: now}:     true,
		{PID: 4, CgroupID: 12, AtNS: now + 1}: true,
	}
	for _, o := range r.seen() {
		if !want[o] {
			t.Fatalf("origin = %+v, want one of %v", o, want)
		}
	}
}

func TestStacksOfOnePidTiedOnCountRankByCgroup(t *testing.T) {
	late, _ := newStackKey(1, 9, []uint64{0x1})
	early, _ := newStackKey(1, 7, []uint64{0x1})
	for range 5 {
		got := rankedStacks(map[stackKey]int{late: 2, early: 2})
		if got[0] != early || got[1] != late {
			t.Fatalf("ranked = %+v, want cgroup 7 before cgroup 9", got)
		}
	}
}
