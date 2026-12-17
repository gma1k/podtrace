package tracer

import (
	"context"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestAnOOMKillTheKernelCouldNotAttributeIsNamedFromProc(t *testing.T) {
	stubProcCgroup(t, map[uint32]uint64{4242: 111, 4343: 222})
	tr := refusingTracer()
	ch := make(chan *events.Event, 2)

	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventOOMKill, PID: 4242}, ch, nil, gatedCounters(), time.Now())
	if e := receive(ch); e == nil || e.CgroupID != 111 {
		t.Fatalf("got %+v, want the targeted victim delivered with its cgroup", e)
	}

	ec := gatedCounters()
	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventOOMKill, PID: 4343}, ch, nil, ec, time.Now())
	if e := receive(ch); e != nil || ec.filtered.Load() != 1 {
		t.Fatalf("got %+v, want another pod's victim refused by the gate", e)
	}
}

func TestOnlyUnattributedOOMKillsAreResolved(t *testing.T) {
	lookups := 0
	orig := procCgroupID
	procCgroupID = func(uint32) (uint64, bool) {
		lookups++
		return 0, false
	}
	t.Cleanup(func() { procCgroupID = orig })

	for _, ev := range []*events.Event{
		{Type: events.EventOOMKill, PID: 5, CgroupID: 9},
		{Type: events.EventOOMKill},
		{Type: events.EventTCPSend, PID: 5},
	} {
		resolveOOMVictimCgroup(ev)
	}
	if lookups != 0 {
		t.Errorf("%d procfs lookups for events that need none", lookups)
	}

	gone := &events.Event{Type: events.EventOOMKill, PID: 6}
	resolveOOMVictimCgroup(gone)
	if lookups != 1 || gone.CgroupID != 0 {
		t.Errorf("lookups %d cgroup %d; a victim already gone keeps cgroup 0", lookups, gone.CgroupID)
	}
}
