package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

func answeringCollector(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func deliveredWithin(t *testing.T, metrics *Metrics, key CRKey, want float64, wait time.Duration) float64 {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		got := testutil.ToFloat64(metrics.SpansDelivered.WithLabelValues(key.Namespace, key.Name))
		if got >= want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAnExporterWithTheFloorShareKeepsDeliveringBeforeTheBatchTimeout(t *testing.T) {
	withShutdownBudget(t, 100*time.Millisecond)
	budget := newSpanQueueBudget(nodeSpanQueueBudget)
	for _, s := range joinMany(budget, "tenant", 511) {
		t.Cleanup(s.leave)
	}
	metrics := NewMetrics()
	key := CRKey{Namespace: "tenant", Name: "busy"}
	e := sdkExporterFor(t, &BundlePayload{Type: bundle.TypeOTLP, Endpoint: answeringCollector(t), Insecure: true},
		key, withMetrics(metrics), withSpanQueueBudget(budget))
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	if got := e.queue.limit(); got != minSpanQueuePerExporter {
		t.Fatalf("share = %d, want the floor %d", got, minSpanQueuePerExporter)
	}

	const bursts, perBurst = 50, 20
	for i := 0; i < bursts; i++ {
		if err := e.Export(context.Background(), errorEvents(perBurst)); err != nil {
			t.Fatalf("Export: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	want := float64(bursts*perBurst) * 0.9
	if got := deliveredWithin(t, metrics, key, want, time.Second); got < want {
		t.Fatalf("delivered %v of %d spans within a second, want at least %v: a share below the batch size waited for the batch timeout", got, bursts*perBurst, want)
	}
}

func TestAnotherNamespacesPodTracesLeaveAnExporterItsFullShare(t *testing.T) {
	withShutdownBudget(t, 100*time.Millisecond)
	budget := newSpanQueueBudget(nodeSpanQueueBudget)
	for _, s := range joinMany(budget, "noisy", 2000) {
		t.Cleanup(s.leave)
	}
	key := CRKey{Namespace: "quiet", Name: "pt"}
	e := sdkExporterFor(t, &BundlePayload{Type: bundle.TypeOTLP, Endpoint: answeringCollector(t), Insecure: true},
		key, withMetrics(NewMetrics()), withSpanQueueBudget(budget))
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	if err := e.Export(context.Background(), errorEvents(1)); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if got := e.queue.limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("an exporter alone in its namespace may hold %d next to 2000 PodTraces elsewhere, want %d", got, maxSpanQueuePerExporter)
	}
}

func TestASmallShareDrainsABurstsTailBeforeTheBatchTimeout(t *testing.T) {
	withShutdownBudget(t, 100*time.Millisecond)
	budget := newSpanQueueBudget(nodeSpanQueueBudget)
	for _, s := range joinMany(budget, "tenant", 255) {
		t.Cleanup(s.leave)
	}
	metrics := NewMetrics()
	key := CRKey{Namespace: "tenant", Name: "bursty"}
	e := sdkExporterFor(t, &BundlePayload{Type: bundle.TypeOTLP, Endpoint: answeringCollector(t), Insecure: true},
		key, withMetrics(metrics), withSpanQueueBudget(budget))
	t.Cleanup(func() { _ = e.Close(context.Background()) })

	limit := e.queue.limit()
	for i := 1; i <= 3; i++ {
		if err := e.Export(context.Background(), errorEvents(200)); err != nil {
			t.Fatalf("Export: %v", err)
		}
		want := float64(int64(i) * limit)
		if got := deliveredWithin(t, metrics, key, want, time.Second); got < want {
			t.Fatalf("after burst %d delivered %v, want %v: the tail of a burst waited for the batch timeout", i, got, want)
		}
	}
}
