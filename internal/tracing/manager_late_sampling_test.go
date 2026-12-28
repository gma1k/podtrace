package tracing

import (
	"context"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestATraceDeclinedAtFirstIsExportedWholeOnceASampledEventJoins(t *testing.T) {
	m, posts := otlpOnlyManager(t, false)
	m.ProcessEvent(declinedRequest(), nil)
	m.exportTraces(context.Background(), true)
	if posts.Load() != 0 {
		t.Fatal("a declined trace was exported")
	}

	m.ProcessEvent(&events.Event{Type: events.EventHTTPReq, CgroupID: 1, CorrelationID: 8, Details: enricherHeader}, nil)

	offered := m.traceTracker.SnapshotForExport(0, true, "otlp")
	if len(offered) != 1 || len(offered[0].Spans) != 2 {
		t.Fatalf("offered %d traces, want one holding both spans", len(offered))
	}
	m.exportTraces(context.Background(), true)
	if posts.Load() != 1 {
		t.Fatalf("%d posts, want 1", posts.Load())
	}
	if got := m.traceTracker.SnapshotForExport(0, true, "otlp"); len(got) != 0 {
		t.Fatalf("%d traces offered again after the export", len(got))
	}
}
