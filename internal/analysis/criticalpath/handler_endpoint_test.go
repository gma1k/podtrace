package criticalpath

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func namedDone(id uint64, target string) *events.Event {
	e := finished(id, 0, 2, 0x100|3)
	e.Target = target
	return e
}

func endpointNames(s Summary) map[string]int {
	names := map[string]int{}
	for _, e := range s.ByEndpoint {
		names[e.Endpoint] = e.Requests
	}
	return names
}

func TestARequestNamedOnlyByItsHandlerIsListedUnderThatName(t *testing.T) {
	c := New()
	c.Feed(namedDone(1, "/grpc.health.v1.Health/Check"))
	c.Feed(namedDone(2, "GET /orders/42"))
	c.Feed(finished(3, 0, 2, 0x100|1))

	names := endpointNames(c.Summary())
	if names["/grpc.health.v1.Health/Check"] != 1 || names["GET /orders/{id}"] != 1 || names[UnknownEndpoint] != 1 {
		t.Fatalf("endpoints %v, want each handler-named request under its route and the unnamed one unseen", names)
	}
	if got := c.Summary().Slowest; len(got) != 3 {
		t.Fatalf("slowest %+v, want the three requests", got)
	}
}

func TestAServedRequestEventStillNamesItsRequest(t *testing.T) {
	c := New()
	c.Feed(roleEvent(1, events.EventHTTPReq, true, "/checkout"))
	c.Feed(namedDone(1, "POST /handler-view"))

	names := endpointNames(c.Summary())
	if names["GET /checkout"] != 1 || len(names) != 1 {
		t.Fatalf("endpoints %v, want the served request's own event to win", names)
	}
}
