package metricsexporter

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gma1k/podtrace/internal/events"
)

func TestGRPCLatencyComesFromTheCallNotTheSend(t *testing.T) {
	grpcLatencyHistogram.Reset()
	t.Cleanup(grpcLatencyHistogram.Reset)

	HandleEventWithContext(&events.Event{Type: events.EventGRPCMethod, LatencyNS: 90_000, Target: "/svc/Send", ProcessName: "p"}, nil)
	HandleEventWithContext(&events.Event{Type: events.EventHTTPResp, LatencyNS: 90_000, Target: "GET /plain", ProcessName: "p"}, nil)
	if got := testutil.CollectAndCount(grpcLatencyHistogram); got != 0 {
		t.Fatalf("%d gRPC series from a send and a plain response, want 0", got)
	}

	HandleEventWithContext(&events.Event{Type: events.EventHTTPResp, GRPC: true, LatencyNS: 25_000_000, Target: "POST /svc/Call", ProcessName: "p"}, nil)
	HandleEventWithContext(&events.Event{Type: events.EventHTTPResp, GRPC: true, LatencyNS: 25_000_000, Target: "200", ProcessName: "p"}, nil)
	for _, method := range []string{"/svc/Call", "unknown"} {
		if !grpcLatencyHistogram.DeleteLabelValues(method, "p", "") {
			t.Errorf("no gRPC latency series for method %q", method)
		}
	}
}
