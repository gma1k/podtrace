package agent

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestTheAgentExporterReadsAResponsesContextOnlyFromItsOwnServer(t *testing.T) {
	e := newStitchExporter()
	for _, details := range []string{
		"200\n" + stitchTracePar,
		"200\nx-b3-traceid: " + stitchTraceID + "\nx-b3-spanid: " + stitchSpanID,
	} {
		client := &events.Event{Type: events.EventHTTPResp, TCPState: events.HTTPRoleBits(false), Details: details}
		if sc, ok := e.remoteParent(client); ok {
			t.Errorf("a peer placed the span in trace %s with %q", sc.TraceID(), details)
		}
		server := &events.Event{Type: events.EventHTTPResp, TCPState: events.HTTPRoleBits(true), Details: details}
		if sc, ok := e.remoteParent(server); !ok || sc.TraceID().String() != stitchTraceID {
			t.Errorf("a served response lost its context with %q", details)
		}
	}
}
