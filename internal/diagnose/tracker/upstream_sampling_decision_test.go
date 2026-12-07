package tracker

import (
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func upstreamEvent(traceID, spanID, parent string, flags uint8) *events.Event {
	return &events.Event{
		Type:         events.EventHTTPReq,
		Timestamp:    uint64(time.Now().UnixNano()),
		TraceID:      traceID,
		SpanID:       spanID,
		ParentSpanID: parent,
		TraceFlags:   flags,
	}
}

func onlyTrace(t *testing.T, traces []*Trace) *Trace {
	t.Helper()
	if len(traces) != 1 {
		t.Fatalf("got %d traces, want 1", len(traces))
	}
	return traces[0]
}

func TestATraceIsDeclinedOnlyWhenEveryUpstreamParentDeclinedIt(t *testing.T) {
	cases := []struct {
		name     string
		events   []*events.Event
		declined bool
	}{
		{"declined", []*events.Event{upstreamEvent("t1", "s1", "p1", 0)}, true},
		{"sampled", []*events.Event{upstreamEvent("t1", "s1", "p1", 1)}, false},
		{"mixed", []*events.Event{upstreamEvent("t1", "s1", "p1", 0), upstreamEvent("t1", "s2", "p2", 1)}, false},
		{"no upstream parent", []*events.Event{upstreamEvent("t1", "s1", "", 0)}, false},
		{"declined with a synthesized span", []*events.Event{upstreamEvent("t1", "s1", "p1", 0), upstreamEvent("t1", "s2", "", 0)}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tt := NewTraceTracker()
			for _, e := range c.events {
				tt.ProcessEvent(e, nil)
			}
			snapshot := onlyTrace(t, tt.SnapshotForExport(0, true, "otlp"))
			if snapshot.UpstreamDeclined() != c.declined {
				t.Fatalf("UpstreamDeclined() = %v, want %v", snapshot.UpstreamDeclined(), c.declined)
			}
			if onlyTrace(t, tt.SnapshotAll()).UpstreamDeclined() != c.declined {
				t.Fatal("SnapshotAll lost the upstream decision")
			}
			if snapshot.Prefix(1).UpstreamDeclined() != c.declined {
				t.Fatal("Prefix lost the upstream decision")
			}
		})
	}
}
