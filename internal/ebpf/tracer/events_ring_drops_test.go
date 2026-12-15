package tracer

import (
	"errors"
	"math"
	"testing"

	"github.com/cilium/ebpf"
)

func TestEventsRingDropsReportOnlyTheGrowthAsRingFull(t *testing.T) {
	tr := &Tracer{}
	var got []int
	tr.SetDropReporter(func(reason string, n int) {
		if reason != eventsRingFullReason {
			t.Errorf("reason %q, want %q", reason, eventsRingFullReason)
		}
		got = append(got, n)
	})
	m := &fakePerCPUCounters{values: map[uint32][]uint64{0: {3, 4}}}
	tr.recordEventsRingDrops(m)
	tr.recordEventsRingDrops(m)
	m.values[0] = []uint64{3, 9}
	tr.recordEventsRingDrops(m)

	if len(got) != 2 || got[0] != 7 || got[1] != 5 {
		t.Errorf("reported %v, want [7 5]", got)
	}
}

func TestEventsRingDropsClampAHugeDelta(t *testing.T) {
	tr := &Tracer{}
	var got int
	tr.SetDropReporter(func(_ string, n int) { got = n })
	tr.recordEventsRingDrops(&fakePerCPUCounters{values: map[uint32][]uint64{0: {math.MaxUint64}}})
	if got != 1<<31-1 {
		t.Errorf("reported %d, want the delta clamped to %d", got, 1<<31-1)
	}
}

func TestEventsRingDropsIgnoreALookupFailure(t *testing.T) {
	tr := &Tracer{}
	called := false
	tr.SetDropReporter(func(string, int) { called = true })
	tr.recordEventsRingDrops(&fakePerCPUCounters{err: errors.New("gone")})
	if called {
		t.Error("a failed read must not report a drop")
	}
}

func TestEventsRingDropsNeedTheirMap(t *testing.T) {
	(&Tracer{}).pollEventsRingDrops()
	(&Tracer{collection: &ebpf.Collection{Maps: map[string]*ebpf.Map{}}}).pollEventsRingDrops()
}
