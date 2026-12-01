package events

import (
	"strings"
	"testing"
)

func TestBoundTextCutsTargetAndDetails(t *testing.T) {
	e := &Event{Target: strings.Repeat("t", 3*MaxTextBytes), Details: strings.Repeat("d", MaxTextBytes+1)}
	e.BoundText()
	if len(e.Target) != MaxTextBytes || len(e.Details) != MaxTextBytes || !strings.HasSuffix(e.Target, "...") {
		t.Fatalf("target %d bytes, details %d bytes, want both cut to %d", len(e.Target), len(e.Details), MaxTextBytes)
	}
}

func TestBoundTextKeepsOrdinaryText(t *testing.T) {
	e := &Event{Target: "GET /a", Details: strings.Repeat("d", MaxTextBytes)}
	e.BoundText()
	if e.Target != "GET /a" || len(e.Details) != MaxTextBytes || strings.HasSuffix(e.Details, "...") {
		t.Fatalf("event changed: %q, %d bytes", e.Target, len(e.Details))
	}
}
