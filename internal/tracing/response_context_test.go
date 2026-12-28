package tracing

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

const (
	responseTraceID = "cccccccccccccccccccccccccccccccc"
	responseSpanID  = "dddddddddddddddd"
	responseW3C     = "traceparent: 00-" + responseTraceID + "-" + responseSpanID + "-01"
	responseB3      = "x-b3-traceid: " + responseTraceID + "\nx-b3-spanid: " + responseSpanID
)

type identityUnderTest struct {
	name    string
	process func(*events.Event) bool
	corr    *correlationCache
}

func identitiesUnderTest(synthesize bool) []identityUnderTest {
	enricher := NewContextEnricher()
	enricher.synthesize = synthesize
	manager := newTestManager(synthesize)
	return []identityUnderTest{
		{"agent", enricher.Enrich, enricher.corr},
		{"session", func(e *events.Event) bool {
			manager.ProcessEvent(e, nil)
			return e.TraceID != ""
		}, manager.corr},
	}
}

func exchange(server bool, requestDetails, responseDetails string) (*events.Event, *events.Event) {
	role := events.HTTPRoleBits(server)
	return &events.Event{Type: events.EventHTTPReq, Timestamp: 1000, CgroupID: 1, CorrelationID: 9, TCPState: role, Details: requestDetails},
		&events.Event{Type: events.EventHTTPResp, Timestamp: 6000, LatencyNS: 5000, CgroupID: 1, CorrelationID: 9, TCPState: role, Details: responseDetails}
}

func TestAResponseHeaderDoesNotOverrideItsRequestsContext(t *testing.T) {
	for _, server := range []bool{true, false} {
		for _, header := range []string{responseW3C, responseB3} {
			for _, id := range identitiesUnderTest(false) {
				t.Run(id.name+"/"+roleName(server)+"/"+header[:11], func(t *testing.T) {
					req, resp := exchange(server, enricherHeader, "200\n"+header)
					if !id.process(req) || !id.process(resp) {
						t.Fatal("the pair was not identified")
					}
					if resp.TraceID != enricherTraceID || resp.ParentSpanID != enricherSpanID || resp.SpanID != req.SpanID {
						t.Fatalf("response landed in %s/%s under %s, want the request's %s/%s under %s",
							resp.TraceID, resp.SpanID, resp.ParentSpanID, req.TraceID, req.SpanID, req.ParentSpanID)
					}
					if n := len(id.corr.m); n != 0 {
						t.Fatalf("%d contexts still pending after the pair completed", n)
					}
				})
			}
		}
	}
}

func TestAServedResponseWithoutARequestContextJoinsTheTraceItsServerNames(t *testing.T) {
	for _, id := range identitiesUnderTest(false) {
		t.Run(id.name, func(t *testing.T) {
			req, resp := exchange(true, "", "200\n"+responseW3C)
			if id.process(req) {
				t.Fatalf("a request with no context got trace %s", req.TraceID)
			}
			if !id.process(resp) || resp.TraceID != responseTraceID || resp.ParentSpanID != responseSpanID {
				t.Fatalf("served response trace = %q parent = %q", resp.TraceID, resp.ParentSpanID)
			}
			if n := len(id.corr.m); n != 0 {
				t.Fatalf("a response left %d contexts pending", n)
			}
		})
	}
}

func TestAPeersResponseCannotPlaceAClientCallInATrace(t *testing.T) {
	for _, header := range []string{responseW3C, responseB3} {
		for _, correlation := range []uint64{0, 9} {
			for _, id := range identitiesUnderTest(false) {
				t.Run(id.name+"/"+header[:11], func(t *testing.T) {
					_, resp := exchange(false, "", "200\n"+header)
					resp.CorrelationID = correlation
					if id.process(resp) || resp.TraceID != "" {
						t.Fatalf("the peer placed the call in trace %s", resp.TraceID)
					}
				})
			}
		}
	}
}

func TestASynthesisedPairStaysTogetherWhenTheResponseNamesAnotherTrace(t *testing.T) {
	for _, id := range identitiesUnderTest(true) {
		t.Run(id.name, func(t *testing.T) {
			req, resp := exchange(true, "", "200\n"+responseW3C)
			if !id.process(req) || !id.process(resp) {
				t.Fatal("synthesis identified no span")
			}
			if resp.TraceID != req.TraceID || resp.SpanID != req.SpanID {
				t.Fatalf("pair split: request %s/%s, response %s/%s", req.TraceID, req.SpanID, resp.TraceID, resp.SpanID)
			}
		})
	}
}

func TestAnExchangeWithAnEchoedHeaderIsOneTimedSpan(t *testing.T) {
	m := newTestManager(false)
	req, resp := exchange(true, enricherHeader, "200\n"+responseW3C)
	m.ProcessEvent(req, nil)
	m.ProcessEvent(resp, nil)
	span := onlySpan(t, m)
	if span.TraceID != enricherTraceID || span.Duration <= 0 {
		t.Fatalf("span = %s lasting %v", span.TraceID, span.Duration)
	}
}

func roleName(server bool) string {
	if server {
		return events.HTTPRoleServer.String()
	}
	return events.HTTPRoleClient.String()
}
