package tracer

import (
	"context"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

const hostileName = "pwn\x1b[31m\x07\xffmark.evil.test"

func TestAConnectNamedFromTheHostnameCacheCarriesNoControlBytes(t *testing.T) {
	ch := make(chan *events.Event, 1)
	dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: events.EventConnect, PID: 7, Target: "10.0.0.1:443", Details: hostileName}, ch)
	e := receive(ch)
	if e == nil {
		t.Fatal("the connect was not delivered")
	}
	if e.Details != "pwn�[31m��mark.evil.test" {
		t.Errorf("Details = %q, want control bytes and invalid UTF-8 replaced", e.Details)
	}
}

func TestKernelDNSEventsCarryNoControlBytes(t *testing.T) {
	for _, typ := range []events.EventType{events.EventDNS, events.EventDNSQuery} {
		ch := make(chan *events.Event, 1)
		dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: typ, PID: 7, Target: hostileName, Details: "alias\x1b.test"}, ch)
		e := receive(ch)
		if e == nil {
			t.Fatalf("%v was not delivered", typ)
		}
		if e.Target != "pwn�[31m��mark.evil.test" || e.Details != "alias�.test" {
			t.Errorf("%v Target %q Details %q, want both sanitized", typ, e.Target, e.Details)
		}
	}
}

func TestOtherEventsKeepTheirTextAsCaptured(t *testing.T) {
	ch := make(chan *events.Event, 1)
	query := "SELECT 1\nFROM t"
	dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: events.EventDBQuery, PID: 7, Details: query}, ch)
	if e := receive(ch); e == nil || e.Details != query {
		t.Errorf("got %+v, want the query text untouched", e)
	}
}
