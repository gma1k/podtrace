package tracer

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/redactor"
)

func TestDispatchBoundsEventTextBeforeRedaction(t *testing.T) {
	tr := newDispatchTestTracer()
	tr.piiRedactor = redactor.Default()
	ev := &events.Event{
		Type:    events.EventHTTPReq,
		Target:  "GET /" + strings.Repeat("a", 4*events.MaxTextBytes),
		Details: "password=hunter2 " + strings.Repeat("d", 4*events.MaxTextBytes),
	}
	got := dispatchOne(t, tr, ev)
	if len(got.Target) > events.MaxTextBytes || len(got.Details) > events.MaxTextBytes {
		t.Fatalf("target %d bytes, details %d bytes, want both at most %d", len(got.Target), len(got.Details), events.MaxTextBytes)
	}
	if !strings.HasPrefix(got.Details, "password=*** ") {
		t.Fatalf("details = %.40q, want redaction after the bound", got.Details)
	}
}
