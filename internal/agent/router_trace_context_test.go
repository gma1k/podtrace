package agent

import (
	"context"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/tracing"
	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

const echoedTraceID = "cccccccccccccccccccccccccccccccc"

func echoedExchange() []*events.Event {
	now := uint64(time.Now().UnixNano())
	role := events.HTTPRoleBits(true)
	return []*events.Event{
		{Type: events.EventHTTPReq, Timestamp: now, CgroupID: 7, CorrelationID: 5, TCPState: role, Details: stitchTracePar},
		{Type: events.EventHTTPResp, Timestamp: now + 1000, CgroupID: 7, CorrelationID: 5, TCPState: role, Details: "200\ntraceparent: 00-" + echoedTraceID + "-dddddddddddddddd-01"},
		{Type: events.EventHTTPReq, Timestamp: now, CgroupID: 7, CorrelationID: 6, TCPState: role, Details: stitchTracePar},
		{Type: events.EventHTTPResp, Timestamp: now + 1000, CgroupID: 7, CorrelationID: 6, TCPState: role, Details: "200"},
		nil,
	}
}

func routedSpans(t *testing.T, batch []*events.Event) []sdktrace.ReadOnlySpan {
	t.Helper()
	rec := &recordingSpanExporter{}
	exp, err := newSDKEventExporter("otlp", CRKey{"ns", "cr"}, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "x:4318"}, rec)
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(nil).WithTraceContext(tracing.NewContextEnricher().Enrich)
	router.Publish([]CRRule{{Key: CRKey{"ns", "cr"}, CgroupIDs: map[uint64]struct{}{7: {}}, Exporter: exp}})
	if err := router.Export(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := router.Close(ctx); err != nil {
		t.Fatal(err)
	}
	return rec.snapshot()
}

func TestTheAgentExportsAResponseInItsRequestsTrace(t *testing.T) {
	spans := routedSpans(t, echoedExchange())
	if len(spans) != 4 {
		t.Fatalf("%d spans exported, want 4", len(spans))
	}
	for _, s := range spans {
		if s.SpanContext().TraceID().String() != stitchTraceID || s.Parent().SpanID().String() != stitchSpanID {
			t.Errorf("%s exported in trace %s under %s, want the request's %s under %s",
				s.Name(), s.SpanContext().TraceID(), s.Parent().SpanID(), stitchTraceID, stitchSpanID)
		}
	}
}

func TestAResponseFollowsItsRequestsSamplingDecision(t *testing.T) {
	batch := echoedExchange()[2:4]
	batch[0].Details = notSampledParentHeaders
	if spans := routedSpans(t, batch); len(spans) != 0 {
		t.Fatalf("%d spans exported for a request its upstream did not sample", len(spans))
	}
}

func TestTheMetricsPlaneReadsTheContextTheRouterResolved(t *testing.T) {
	enabled := config.WorkloadMetricsEnabled
	config.WorkloadMetricsEnabled = true
	t.Cleanup(func() { config.WorkloadMetricsEnabled = enabled })
	metrics := NewMetrics()
	enricher := NewPodEnricher()
	enricher.Snapshot([]PodCgroupEntry{{
		CgroupID: 7, ContainerName: "c",
		Pod: &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "p"}},
	}})
	router := NewRouter(nil).WithTraceContext(tracing.NewContextEnricher().Enrich)
	exporters, _, _, err := buildExporters(router, metrics, enricher, nil, logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	batch := echoedExchange()[:2]
	for _, e := range exporters {
		if err := e.Export(context.Background(), batch); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
	}
	if got := exemplarTraceIDs(t, metrics.registry); len(got) != 1 || !got[stitchTraceID] {
		t.Fatalf("exemplar traces = %v, want only the request's %s", got, stitchTraceID)
	}
}

func exemplarTraceIDs(t *testing.T, g prometheus.Gatherer) map[string]bool {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	note := func(e *dto.Exemplar) {
		for _, l := range e.GetLabel() {
			if l.GetName() == "trace_id" {
				out[l.GetValue()] = true
			}
		}
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			note(m.GetCounter().GetExemplar())
			for _, b := range m.GetHistogram().GetBucket() {
				note(b.GetExemplar())
			}
		}
	}
	return out
}
