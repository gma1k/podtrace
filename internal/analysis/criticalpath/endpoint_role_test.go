package criticalpath

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func roleEvent(id uint64, typ events.EventType, server bool, target string) *events.Event {
	e := httpEvent(id, typ)
	e.Target = target
	e.TCPState = events.HTTPRoleBits(server)
	return e
}

func TestClientCallsDoNotTakeEndpointSlots(t *testing.T) {
	c := New()
	for id := uint64(1); id <= 2*maxEndpoints; id++ {
		c.Feed(roleEvent(id, events.EventHTTPReq, false, "/downstream"))
		c.Feed(roleEvent(id, events.EventHTTPResp, false, "/downstream"))
	}
	if len(c.endpoints) != 0 {
		t.Fatalf("%d client-call ids hold endpoint slots; they never receive a request-done", len(c.endpoints))
	}
}

func TestServedRequestKeepsItsEndpointThroughClientFanOut(t *testing.T) {
	c := New()
	const served = uint64(1)
	c.Feed(roleEvent(served, events.EventHTTPReq, true, "/checkout"))
	for id := uint64(100); id < 100+2*maxEndpoints; id++ {
		c.Feed(roleEvent(id, events.EventHTTPReq, false, "/inventory"))
	}
	if got := c.endpoints[requestKey{correlationID: served}]; got != "GET /checkout" {
		t.Fatalf("served endpoint = %q after fan-out, want %q", got, "GET /checkout")
	}
}

func TestUnknownRoleEndpointsAreStillRemembered(t *testing.T) {
	c := New()
	c.Feed(httpEvent(7, events.EventHTTPReq))
	if _, ok := c.endpoints[requestKey{correlationID: 7}]; !ok {
		t.Fatal("an event without a known role may be a served request and must keep its endpoint")
	}
}
