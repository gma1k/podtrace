package tracer

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/bpftest"
	"github.com/gma1k/podtrace/internal/events"
)

func counterValue(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, mf := range families {
		if mf.GetName() != name {
			continue
		}
	metrics:
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if want, ok := labels[l.GetName()]; ok && want != l.GetValue() {
					continue metrics
				}
			}
			return m.GetCounter().GetValue()
		}
	}
	return 0
}

func refusingTracer() *Tracer {
	tr := newDispatchTestTracer()
	tr.storeCgroupIDs(map[uint64]struct{}{111: {}})
	tr.cgroupIDsAuthoritative.Store(true)
	return tr
}

func gatedCounters() *eventCounters {
	var collected, filtered, parsed atomic.Int64
	var filteringDisabled atomic.Bool
	return &eventCounters{collected: &collected, filtered: &filtered, parsed: &parsed, filteringDisabled: &filteringDisabled}
}

func TestARefusedEventIsNeitherAttributedNorCountedAsAnError(t *testing.T) {
	tr := refusingTracer()
	ec := gatedCounters()
	ch := make(chan *events.Event, 1)
	attributedBefore := attrCounter(t, attributionSourceNone, "dns")
	errorLabels := map[string]string{"event_type": (&events.Event{Type: events.EventTCPSend}).TypeString(), "error_code": "-32"}
	errorsBefore := counterValue(t, "podtrace_errors_total", errorLabels)

	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventDNS, PID: deadPID, CgroupID: 222}, ch, nil, ec, time.Now())
	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventTCPSend, PID: deadPID, CgroupID: 222, Error: -32}, ch, nil, ec, time.Now())

	if receive(ch) != nil {
		t.Fatal("an event from an untargeted cgroup was dispatched")
	}
	if ec.filtered.Load() != 2 {
		t.Errorf("filtered = %d, want 2", ec.filtered.Load())
	}
	if got := attrCounter(t, attributionSourceNone, "dns"); got != attributedBefore {
		t.Errorf("attribution counted %v times for an event the gate refused", got-attributedBefore)
	}
	if got := counterValue(t, "podtrace_errors_total", errorLabels); got != errorsBefore {
		t.Errorf("podtrace_errors_total grew by %v for an event the gate refused", got-errorsBefore)
	}
}

func TestAnAdmittedEventIsStillAttributedAndCountedAsAnError(t *testing.T) {
	tr := refusingTracer()
	ch := make(chan *events.Event, 2)
	attributedBefore := attrCounter(t, attributionSourceNone, "dns")
	errorLabels := map[string]string{"event_type": (&events.Event{Type: events.EventTCPSend}).TypeString(), "error_code": "-32"}
	errorsBefore := counterValue(t, "podtrace_errors_total", errorLabels)

	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventDNS, PID: deadPID, CgroupID: 111}, ch, nil, gatedCounters(), time.Now())
	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventTCPSend, PID: deadPID, CgroupID: 111, Error: -32}, ch, nil, gatedCounters(), time.Now())

	first, second := receive(ch), receive(ch)
	if first == nil || second == nil {
		t.Fatal("an event from a targeted cgroup was not dispatched")
	}
	if got := attrCounter(t, attributionSourceNone, "dns"); got != attributedBefore+1 {
		t.Errorf("attribution grew by %v, want 1", got-attributedBefore)
	}
	if got := counterValue(t, "podtrace_errors_total", errorLabels); got != errorsBefore+1 {
		t.Errorf("podtrace_errors_total grew by %v, want 1", got-errorsBefore)
	}
}

func TestARefusedEventStillReleasesItsStack(t *testing.T) {
	stacks, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.Hash, KeySize: 8, ValueSize: uint32(8*config.MaxStackDepth + 8), MaxEntries: 4,
	})
	if err != nil {
		bpftest.SkipUnlessRequired(t, "cannot create a BPF map here (needs CAP_BPF): %v", err)
	}
	defer func() { _ = stacks.Close() }()
	for _, key := range []uint64{1, 2} {
		value := stackTraceValue{Nr: 1}
		value.IPs[0] = 0xfeed
		if err := stacks.Put(&key, &value); err != nil {
			t.Fatal(err)
		}
	}
	tr := refusingTracer()
	ch := make(chan *events.Event, 1)
	slow := uint64(config.MinLatencyForStackNS)

	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventTCPSend, PID: deadPID, CgroupID: 222, StackKey: 1, LatencyNS: slow}, ch, stacks, gatedCounters(), time.Now())
	tr.processAndDispatch(context.Background(), &events.Event{Type: events.EventTCPSend, PID: deadPID, CgroupID: 111, StackKey: 2, LatencyNS: slow}, ch, stacks, gatedCounters(), time.Now())

	var value stackTraceValue
	for _, key := range []uint64{1, 2} {
		if err := stacks.Lookup(&key, &value); err == nil {
			t.Errorf("stack %d is still in the map after its event was handled", key)
		}
	}
	admitted := receive(ch)
	if admitted == nil || len(admitted.Stack) != 1 || admitted.Stack[0] != 0xfeed {
		t.Errorf("the admitted event's stack = %+v, want the captured frame", admitted)
	}
}

func TestAnEventWithoutAStackKeyLeavesTheMapAlone(t *testing.T) {
	discardStack(nil, &events.Event{StackKey: 1})
	discardStack(&ebpf.Map{}, &events.Event{})
}

func TestAFastEventsStackIsReleasedUnread(t *testing.T) {
	stacks, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.Hash, KeySize: 8, ValueSize: uint32(8*config.MaxStackDepth + 8), MaxEntries: 4,
	})
	if err != nil {
		bpftest.SkipUnlessRequired(t, "cannot create a BPF map here (needs CAP_BPF): %v", err)
	}
	defer func() { _ = stacks.Close() }()
	key, value := uint64(1), stackTraceValue{Nr: 1}
	if err := stacks.Put(&key, &value); err != nil {
		t.Fatal(err)
	}
	ch := make(chan *events.Event, 1)
	refusingTracer().processAndDispatch(context.Background(), &events.Event{Type: events.EventTCPSend, PID: deadPID, CgroupID: 111, StackKey: key}, ch, stacks, gatedCounters(), time.Now())
	if err := stacks.Lookup(&key, &value); err == nil {
		t.Error("the stack is still in the map")
	}
	if e := receive(ch); e == nil || len(e.Stack) != 0 {
		t.Errorf("event = %+v, want it without the stack no report shows", e)
	}
}
