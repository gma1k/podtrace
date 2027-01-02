package workloadmetrics

import (
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

func checkConnectionOutcomes(t *testing.T, sink *Sink) {
	t.Helper()
	got := connectionOutcomes(t, sink)
	if len(got) != 3 || got["unanswered"] != 4 || got["ok"] != 2 || got["error"] != 1 {
		t.Errorf("outcomes = %v, want 4 unanswered, 2 ok and 1 error", got)
	}
}

func TestTheEventPathCountsUnansweredConnectsApart(t *testing.T) {
	sink, _ := newTestSink(t, 0)
	record := func(count int, e events.Event) {
		e.Type, e.K8s = events.EventConnectResult, enriched()
		for i := 0; i < count; i++ {
			base, _ := sink.baseLabelValues(&e)
			sink.record(&e, base)
		}
	}
	record(4, events.Event{TCPState: events.ConnectResultUnanswered})
	record(2, events.Event{})
	record(1, events.Event{Error: -111})
	checkConnectionOutcomes(t, sink)
}

func TestTheKernelPathCountsUnansweredConnectsApart(t *testing.T) {
	sink, _ := kernelSink(t)
	sink.IngestKernel([]kernelagg.Row{
		kernelRow(events.EventConnectResult, events.ConnectResultUnanswered, kernelagg.BucketNone, 4, 0, 0),
		kernelRow(events.EventConnectResult, 0, kernelagg.BucketNone, 2, 0, 0),
		kernelRow(events.EventConnectResult, 1<<6, kernelagg.BucketNone, 1, 0, 0),
	})
	checkConnectionOutcomes(t, sink)
}
