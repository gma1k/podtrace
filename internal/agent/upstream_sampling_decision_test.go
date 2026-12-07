package agent

import (
	"context"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

const (
	sampledParentHeaders    = "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	notSampledParentHeaders = "traceparent: 00-5bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
	b3DeclinedHeaders       = "x-b3-traceid: 463ac35c9f6413ad48485a3953bb6124\nx-b3-spanid: a2fb4a1d1a96d312\nx-b3-sampled: 0"
	b3DeferredHeaders       = "x-b3-traceid: 563ac35c9f6413ad48485a3953bb6124\nx-b3-spanid: a2fb4a1d1a96d312"
)

func exportedTraceIDs(t *testing.T, b *bundle.Payload, batch []*events.Event) map[string]bool {
	t.Helper()
	rec := &recordingSpanExporter{}
	exp, err := newSDKEventExporter("otlp", CRKey{"ns", "cr"}, b, rec)
	if err != nil {
		t.Fatalf("newSDKEventExporter: %v", err)
	}
	if err := exp.Export(context.Background(), batch); err != nil {
		t.Fatalf("Export: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exp.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	out := map[string]bool{}
	for _, s := range rec.snapshot() {
		out[s.SpanContext().TraceID().String()] = true
	}
	return out
}

func upstreamDecisionBatch() []*events.Event {
	now := uint64(time.Now().UnixNano())
	return []*events.Event{
		{Type: events.EventHTTPReq, Timestamp: now, Details: sampledParentHeaders},
		{Type: events.EventHTTPReq, Timestamp: now, Details: notSampledParentHeaders},
		{Type: events.EventHTTPReq, Timestamp: now, Details: b3DeclinedHeaders},
		{Type: events.EventHTTPReq, Timestamp: now, Details: b3DeferredHeaders},
		{Type: events.EventDNS, Timestamp: now, Target: "example.com"},
	}
}

func TestTheAgentFollowsTheUpstreamSamplingDecision(t *testing.T) {
	got := exportedTraceIDs(t, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "x:4318"}, upstreamDecisionBatch())

	if !got["4bf92f3577b34da6a3ce929d0e0e4736"] {
		t.Error("the span under a sampled W3C parent was not exported")
	}
	if got["5bf92f3577b34da6a3ce929d0e0e4736"] {
		t.Error("the span under a W3C parent marked not sampled was exported")
	}
	if got["463ac35c9f6413ad48485a3953bb6124"] {
		t.Error("the span under a B3 parent with X-B3-Sampled: 0 was exported")
	}
	if !got["563ac35c9f6413ad48485a3953bb6124"] {
		t.Error("the span under a B3 parent that deferred the decision was not exported")
	}
	if len(got) != 3 {
		t.Errorf("exported %d traces, want 3 (two sampled parents and the root DNS span)", len(got))
	}
}

func TestExportUnsampledSpansKeepsEverySpan(t *testing.T) {
	got := exportedTraceIDs(t, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "x:4318", ExportUnsampledSpans: true}, upstreamDecisionBatch())

	for _, id := range []string{"4bf92f3577b34da6a3ce929d0e0e4736", "5bf92f3577b34da6a3ce929d0e0e4736", "463ac35c9f6413ad48485a3953bb6124", "563ac35c9f6413ad48485a3953bb6124"} {
		if !got[id] {
			t.Errorf("trace %s was not exported with exportUnsampledSpans on", id)
		}
	}
	if len(got) != 5 {
		t.Errorf("exported %d traces, want all 5", len(got))
	}
}

func TestTheSampleRateStillAppliesUnderASampledParent(t *testing.T) {
	none := 0.0
	got := exportedTraceIDs(t, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "x:4318", Sample: &none, SamplingKey: "k"}, upstreamDecisionBatch())

	if len(got) != 0 {
		t.Fatalf("exported %d traces at a 0%% sample rate, want none", len(got))
	}
}
