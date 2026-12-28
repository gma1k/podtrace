package extractor

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestExtractFromEventReadsOnlyHeadersTheTracedSideVouchesFor(t *testing.T) {
	const header = "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	client, server := events.HTTPRoleBits(false), events.HTTPRoleBits(true)
	for _, tt := range []struct {
		name  string
		event events.Event
		want  bool
	}{
		{"client request", events.Event{Type: events.EventHTTPReq, TCPState: client, Details: header}, true},
		{"served request", events.Event{Type: events.EventHTTPReq, TCPState: server, Details: header}, true},
		{"served response", events.Event{Type: events.EventHTTPResp, TCPState: server, Details: "200\n" + header}, true},
		{"peer's response", events.Event{Type: events.EventHTTPResp, TCPState: client, Details: "200\n" + header}, false},
		{"no trace header", events.Event{Type: events.EventHTTPReq, Details: "x-request-id: 1"}, false},
		{"no headers", events.Event{Type: events.EventHTTPReq}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewHTTPExtractor().ExtractFromEvent(&tt.event); (got != nil) != tt.want {
				t.Fatalf("context = %+v, want one = %v", got, tt.want)
			}
		})
	}
}
