package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/otlpresponse"
	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

func observedCollector(t *testing.T, status int, contentType, body string) (*deliveryObservingExporter, *Metrics, *deliveryHealth) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	inner, err := newOTLPSpanExporter(&BundlePayload{Type: bundle.TypeOTLP, Endpoint: srv.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	m := NewMetrics()
	h := newDeliveryHealth()
	e := &deliveryObservingExporter{inner: inner, cr: deliveryCR, name: "otlp", metrics: m, delivery: h}
	h.register(deliveryCR, e)
	t.Cleanup(func() { _ = e.Shutdown(context.Background()) })
	return e, m, h
}

func TestACollectorThatAcceptsWithAnUnreadableAnswerDeliversTheBatch(t *testing.T) {
	e, m, h := observedCollector(t, http.StatusOK, "application/json", "OK")

	for i := 0; i < 2; i++ {
		if err := e.ExportSpans(context.Background(), readOnlySpans(4)); err != nil {
			t.Fatalf("a 2xx failed the batch: %v", err)
		}
	}

	if _, failing := h.failing(deliveryCR); failing {
		t.Fatal("a 2xx marked the PodTrace's delivery as failing")
	}
	labels := prometheus.Labels{"cr_namespace": deliveryCR.Namespace, "cr_name": deliveryCR.Name}
	if got := counterValue(t, m.SpansDelivered, labels); got != 8 {
		t.Fatalf("spans_delivered_total = %v, want 8", got)
	}
	if !e.unreadableAnswerLogged.Load() {
		t.Fatal("the unreadable answer was not logged")
	}
}

func TestAnErrorAnswerReachesTheAgentCutShort(t *testing.T) {
	e, _, h := observedCollector(t, http.StatusBadRequest, "text/plain", strings.Repeat("e", 4<<20))

	err := e.ExportSpans(context.Background(), readOnlySpans(2))
	if err == nil {
		t.Fatal("a 400 must fail the batch")
	}
	if len(err.Error()) > otlpresponse.MaxErrorBodyBytes+512 {
		t.Fatalf("collector error is %d bytes, want the body cut to %d", len(err.Error()), otlpresponse.MaxErrorBodyBytes)
	}
	if _, failing := h.failing(deliveryCR); !failing {
		t.Fatal("a 400 must mark the PodTrace's delivery as failing")
	}
	if e.unreadableAnswerLogged.Load() {
		t.Fatal("a 400 was taken for an accepted batch")
	}
}
