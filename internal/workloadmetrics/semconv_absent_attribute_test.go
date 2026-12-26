package workloadmetrics

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/semconv/v1.40.0/rpcconv"

	"github.com/gma1k/podtrace/internal/events"
)

func TestTheRPCFamilyMatchesTheConventionsOwnInstrument(t *testing.T) {
	want := rpcconv.ServerCallDuration{}
	name, unit := otlpIdentityFor(semconvRPCDuration)
	if name != want.Name() || unit != want.Unit() {
		t.Errorf("RPC family is %q in %q, want %q in %q; a mismatched unit is read 1000 times off", name, unit, want.Name(), want.Unit())
	}
}

func TestAnUnknownStatusIsAbsentOverOTLP(t *testing.T) {
	sink, reg := newSemconvSink(t, 0)
	export(t, sink, &events.Event{Type: events.EventHTTPResp, LatencyNS: 1_000_000, HTTPMethod: "GET", K8s: enriched()})

	metric := findMetric(t, produce(t, reg), "http.server.request.duration")
	points := metric.Data.(metricdata.Histogram[float64]).DataPoints
	if len(points) != 1 {
		t.Fatalf("got %d points, want 1", len(points))
	}
	if got, ok := points[0].Attributes.Value(attribute.Key("http.response.status_code")); ok {
		t.Errorf("status code = %q, want it left out for a response with no status", got.AsString())
	}
	if _, ok := points[0].Attributes.Value(attribute.Key("http.request.method")); !ok {
		t.Error("the known attributes were dropped too")
	}
}
