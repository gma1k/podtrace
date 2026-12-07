package exporter

import (
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/diagnose/tracker"
)

func datadogSpanFor(traceID string) datadogSpan {
	return datadogSpans(&tracker.Trace{
		TraceID: traceID,
		Spans: []*tracker.Span{{
			TraceID:   traceID,
			SpanID:    "00f067aa0ba902b7",
			Operation: "op",
			StartTime: time.Now(),
		}},
	})[0]
}

func TestDatadogCarriesTheUpperHalfOfA128BitTraceID(t *testing.T) {
	span := datadogSpanFor("4bf92f3577b34da6a3ce929d0e0e4736")

	if span.Meta[datadogTraceIDHighTag] != "4bf92f3577b34da6" {
		t.Fatalf("%s = %q, want the upper 64 bits", datadogTraceIDHighTag, span.Meta[datadogTraceIDHighTag])
	}
	if span.TraceID != 0xa3ce929d0e0e4736 {
		t.Fatalf("trace_id = %x, want the lower 64 bits", span.TraceID)
	}
}

func TestDatadogOmitsTheUpperHalfWhenThereIsNone(t *testing.T) {
	for name, traceID := range map[string]string{
		"64-bit id widened with zeros": "0000000000000000a3ce929d0e0e4736",
		"64-bit id":                    "a3ce929d0e0e4736",
		"not hex":                      "zzzzzzzzzzzzzzzza3ce929d0e0e4736",
	} {
		t.Run(name, func(t *testing.T) {
			if v, ok := datadogSpanFor(traceID).Meta[datadogTraceIDHighTag]; ok {
				t.Fatalf("%s = %q, want it absent", datadogTraceIDHighTag, v)
			}
		})
	}
}

func TestDatadogLowerCasesTheUpperHalf(t *testing.T) {
	if got := datadogSpanFor("4BF92F3577B34DA6a3ce929d0e0e4736").Meta[datadogTraceIDHighTag]; got != "4bf92f3577b34da6" {
		t.Fatalf("%s = %q, want lower-case hex", datadogTraceIDHighTag, got)
	}
}
