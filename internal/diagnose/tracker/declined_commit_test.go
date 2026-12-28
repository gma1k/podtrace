package tracker

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func spanOfUpstream(span string, flags uint8) *events.Event {
	return &events.Event{Type: events.EventHTTPReq, TraceID: "t", SpanID: span, ParentSpanID: "p", TraceFlags: flags}
}

func offeredSpans(tt *TraceTracker, exporter string) int {
	n := 0
	for _, tr := range tt.SnapshotForExport(0, true, exporter) {
		n += len(tr.Spans)
	}
	return n
}

func TestDeclinedSpansStayWithheldUntilASampledEventJoins(t *testing.T) {
	tt := NewTraceTracker()
	tt.ProcessEvent(spanOfUpstream("a", 0), nil)
	tt.CommitDeclined(tt.SnapshotForExport(0, true, "otlp"), "otlp")
	tt.ProcessEvent(spanOfUpstream("b", 0), nil)
	tt.CommitDeclined(tt.SnapshotForExport(0, true, "otlp"), "otlp")
	if n := offeredSpans(tt, "otlp"); n != 0 {
		t.Fatalf("%d withheld spans offered again", n)
	}

	tt.ProcessEvent(spanOfUpstream("c", 1), nil)
	if n := offeredSpans(tt, "otlp"); n != 3 {
		t.Fatalf("%d spans offered, want all 3", n)
	}
	tt.CommitExport(tt.SnapshotForExport(0, true, "otlp"), "otlp")
	tt.ProcessEvent(spanOfUpstream("d", 1), nil)
	if n := offeredSpans(tt, "otlp"); n != 1 {
		t.Fatalf("%d spans offered, want only the new one", n)
	}
}

func TestASampledEventBetweenSnapshotAndCommitKeepsTheTraceOffered(t *testing.T) {
	tt := NewTraceTracker()
	tt.ProcessEvent(spanOfUpstream("a", 0), nil)
	declined := tt.SnapshotForExport(0, true, "otlp")
	tt.ProcessEvent(spanOfUpstream("b", 1), nil)
	tt.CommitDeclined(declined, "otlp")
	if n := offeredSpans(tt, "otlp"); n != 2 {
		t.Fatalf("%d spans offered, want both", n)
	}
}

func TestDeclinedSpansAreCountedPerExporter(t *testing.T) {
	tt := NewTraceTracker()
	tt.ProcessEvent(spanOfUpstream("a", 0), nil)
	tt.CommitDeclined(tt.SnapshotForExport(0, true, "otlp"), "otlp")
	tt.CommitExport(tt.SnapshotForExport(0, true, "zipkin"), "zipkin")
	tt.ProcessEvent(spanOfUpstream("b", 1), nil)
	if otlp, zipkin := offeredSpans(tt, "otlp"), offeredSpans(tt, "zipkin"); otlp != 2 || zipkin != 1 {
		t.Fatalf("otlp offered %d spans and zipkin %d, want 2 and 1", otlp, zipkin)
	}
}
