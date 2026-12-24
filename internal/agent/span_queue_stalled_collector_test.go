package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

func stalledCollector(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func errorEvents(n int) []*events.Event {
	now := uint64(time.Now().UnixNano())
	out := make([]*events.Event, n)
	for i := range out {
		out[i] = &events.Event{Type: events.EventHTTPReq, Timestamp: now, Target: "/" + strings.Repeat("p", 120), Error: 1}
	}
	return out
}

func sdkExporterFor(t *testing.T, payload *BundlePayload, key CRKey, opts ...sdkOption) *sdkEventExporter {
	t.Helper()
	exp, err := BuildExporter(payload, key, opts...)
	if err != nil {
		t.Fatalf("BuildExporter %s: %v", key, err)
	}
	sdk, ok := exp.(*sdkEventExporter)
	if !ok {
		t.Fatalf("BuildExporter returned %T", exp)
	}
	return sdk
}

func TestManyPodTracesAgainstAStalledCollectorShareOneSpanBudget(t *testing.T) {
	withShutdownBudget(t, 100*time.Millisecond)
	endpoint := stalledCollector(t)
	const podTraces, eventsEach = 40, 1000
	budget := newSpanQueueBudget(1024)
	metrics := NewMetrics()
	percent := int32(1)

	exporters := make([]*sdkEventExporter, 0, podTraces)
	for i := 0; i < podTraces; i++ {
		key := CRKey{Namespace: "tenant", Name: "pt-" + string(rune('a'+i%26)) + string(rune('a'+i/26))}
		exporters = append(exporters, sdkExporterFor(t, &BundlePayload{
			Type: bundle.TypeOTLP, Endpoint: endpoint, Insecure: true,
			Thresholds: &bundle.Thresholds{ErrorRatePercent: &percent},
		}, key, withMetrics(metrics), withSpanQueueBudget(budget)))
	}
	for _, e := range exporters {
		if err := e.Export(context.Background(), errorEvents(eventsEach)); err != nil {
			t.Fatalf("Export: %v", err)
		}
	}

	limit := exporters[0].queue.limit()
	if limit != minSpanQueuePerExporter {
		t.Fatalf("each of %d exporters may hold %d, want the floor %d", podTraces, limit, minSpanQueuePerExporter)
	}
	var held int64
	for _, e := range exporters {
		h := e.queue.held.Load()
		held += h
		if got := testutil.ToFloat64(metrics.SpansBatched.WithLabelValues(e.cr.Namespace, e.cr.Name)); got != eventsEach {
			t.Fatalf("%s spans_batched_total = %v, want every event counted (%d)", e.cr, got, eventsEach)
		}
		if got := testutil.ToFloat64(metrics.ThresholdTripped.WithLabelValues(e.cr.Namespace, e.cr.Name, "error_rate")); got != eventsEach {
			t.Fatalf("%s error_rate trips = %v, want %d: a refused span still trips its threshold", e.cr, got, eventsEach)
		}
	}
	if bound := budget.total + podTraces*int64(minSpanQueuePerExporter); held > bound {
		t.Fatalf("the node holds %d spans, want at most the budget plus every floor (%d)", held, bound)
	}
	if got := budget.held.Load(); got != held {
		t.Fatalf("the budget counts %d held spans, the exporters hold %d", got, held)
	}

	var closing sync.WaitGroup
	for _, e := range exporters {
		closing.Go(func() { _ = e.Close(context.Background()) })
	}
	closing.Wait()
	if got := budget.exporterCount(); got != 0 {
		t.Fatalf("%d exporters still share the budget after all closed", got)
	}
}

func TestARatioSampledExporterCountsOnlySampledSpansItRefuses(t *testing.T) {
	withShutdownBudget(t, 100*time.Millisecond)
	budget := newSpanQueueBudget(int64(minSpanQueuePerExporter))
	metrics := NewMetrics()
	sample := 0.5
	key := CRKey{Namespace: "tenant", Name: "sampled"}
	e := sdkExporterFor(t, &BundlePayload{Type: bundle.TypeOTLP, Endpoint: stalledCollector(t), Insecure: true, Sample: &sample},
		key, withMetrics(metrics), withSpanQueueBudget(budget))
	t.Cleanup(func() { _ = e.Close(context.Background()) })

	const total = 2000
	if err := e.Export(context.Background(), errorEvents(total)); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if h := e.queue.held.Load(); h > int64(minSpanQueuePerExporter) {
		t.Fatalf("holds %d spans, over the share of %d", h, minSpanQueuePerExporter)
	}
	batched := testutil.ToFloat64(metrics.SpansBatched.WithLabelValues(key.Namespace, key.Name))
	if batched <= float64(minSpanQueuePerExporter) || batched >= total {
		t.Fatalf("spans_batched_total = %v, want the sampled share of %d events", batched, total)
	}
}

func TestAHealthyCollectorGetsEverySpanAndTheShareEmpties(t *testing.T) {
	cs := newCaptureServer()
	defer cs.close()
	budget := newSpanQueueBudget(nodeSpanQueueBudget)
	metrics := NewMetrics()
	key := CRKey{Namespace: "tenant", Name: "healthy"}
	e := sdkExporterFor(t, &BundlePayload{Type: bundle.TypeOTLP, Endpoint: cs.endpointHostPort(), Insecure: true},
		key, withMetrics(metrics), withSpanQueueBudget(budget))

	const total = 500
	if err := e.Export(context.Background(), errorEvents(total)); err != nil {
		t.Fatalf("Export: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.tp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	if got := testutil.ToFloat64(metrics.SpansDelivered.WithLabelValues(key.Namespace, key.Name)); got != total {
		t.Fatalf("spans_delivered_total = %v, want %d", got, total)
	}
	if h := e.queue.held.Load(); h != 0 {
		t.Fatalf("the share still holds %d spans after delivery", h)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := budget.exporterCount(); got != 0 {
		t.Fatalf("exporters = %d after Close", got)
	}
}
