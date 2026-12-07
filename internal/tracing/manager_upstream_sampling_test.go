package tracing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

func otlpOnlyManager(t *testing.T, exportUnsampled bool) (*Manager, *atomic.Int64) {
	t.Helper()
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	saved := []func(){}
	setString := func(p *string, v string) { old := *p; *p = v; saved = append(saved, func() { *p = old }) }
	setBool := func(p *bool, v bool) { old := *p; *p = v; saved = append(saved, func() { *p = old }) }
	setFloat := func(p *float64, v float64) { old := *p; *p = v; saved = append(saved, func() { *p = old }) }
	t.Cleanup(func() {
		for _, restore := range saved {
			restore()
		}
	})
	setBool(&config.TracingEnabled, true)
	setBool(&config.ExportUnsampledSpans, exportUnsampled)
	setFloat(&config.TracingSampleRate, 1.0)
	setString(&config.OTLPEndpoint, srv.URL)
	setString(&config.JaegerEndpoint, "")
	setString(&config.SplunkEndpoint, "")
	setString(&config.DataDogEndpoint, "")
	setString(&config.ZipkinEndpoint, "")

	m, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if m.exportUnsampled != exportUnsampled {
		t.Fatalf("exportUnsampled = %v, want it read from the configuration", m.exportUnsampled)
	}
	return m, &posts
}

func declinedRequest() *events.Event {
	return &events.Event{
		Type:          events.EventHTTPReq,
		CgroupID:      1,
		CorrelationID: 7,
		Details:       "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
	}
}

func TestTheManagerDoesNotExportATraceItsUpstreamDeclined(t *testing.T) {
	m, posts := otlpOnlyManager(t, false)
	m.ProcessEvent(declinedRequest(), nil)

	m.exportTraces(context.Background(), true)

	if posts.Load() != 0 {
		t.Fatalf("collector saw %d posts for a declined trace, want none", posts.Load())
	}
	if got := m.traceTracker.SnapshotForExport(m.exportInterval, true, "otlp"); len(got) != 0 {
		t.Fatalf("the declined trace is offered again: %d traces", len(got))
	}
	if got := m.traceTracker.SnapshotAll(); len(got) != 1 {
		t.Fatalf("the declined trace left the tracker: %d traces, want 1 for the flow graph", len(got))
	}
	if st := m.ExportStatus(); len(st) != 0 {
		t.Fatalf("a declined trace counted as an export: %+v", st)
	}
}

func TestTheManagerExportsDeclinedTracesWhenAskedTo(t *testing.T) {
	m, posts := otlpOnlyManager(t, true)
	m.ProcessEvent(declinedRequest(), nil)

	m.exportTraces(context.Background(), true)

	if posts.Load() != 1 {
		t.Fatalf("collector saw %d posts, want the declined trace exported", posts.Load())
	}
}

func TestTheManagerExportsSampledTracesBesideDeclinedOnes(t *testing.T) {
	m, posts := otlpOnlyManager(t, false)
	m.ProcessEvent(declinedRequest(), nil)
	m.ProcessEvent(&events.Event{
		Type:          events.EventHTTPReq,
		CgroupID:      1,
		CorrelationID: 8,
		Details:       "traceparent: 00-5bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	}, nil)

	m.exportTraces(context.Background(), true)

	if posts.Load() != 1 {
		t.Fatalf("collector saw %d posts, want the sampled trace exported", posts.Load())
	}
	if got := m.traceTracker.SnapshotForExport(m.exportInterval, true, "otlp"); len(got) != 0 {
		t.Fatalf("%d traces are offered again after the export", len(got))
	}
}
