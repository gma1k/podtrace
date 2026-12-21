package h2decode

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
)

const peerChosenTraceparent = "00-deadbeefdeadbeefdeadbeefdeadbeef-1111111111111111-01"

func TestAPeerResponseCannotChooseTheTraceOfAClientCall(t *testing.T) {
	d := New()
	be, ibe := newBlockEncoder(), newBlockEncoder()
	req := singleEvent(t, d.Ingest(rec(100, DirEgress, 0, 1, be.encode(reqFields("GET", "/")...))))
	if req.Details != "" {
		t.Fatalf("request details = %q", req.Details)
	}
	resp := singleEvent(t, d.Ingest(rec(100, DirIngress, 0, 1, ibe.encode(
		hf(":status", "200"), hf("traceparent", peerChosenTraceparent)))))
	if resp.Type != events.EventHTTPResp || resp.Target != "GET /" {
		t.Fatalf("response = %+v", resp)
	}
	if strings.Contains(resp.Details, "traceparent") {
		t.Fatalf("details = %q, want the peer's traceparent dropped", resp.Details)
	}
	if tc := extractor.NewHTTPExtractor().ExtractFromRawHeaders(resp.Details); tc != nil {
		t.Fatalf("trace context %+v recovered from a peer's response", tc)
	}
}

func TestAPeerResponseKeepsItsCapturedHeadersWithoutItsTraceparent(t *testing.T) {
	d := New()
	d.SetCaptureHeaders([]string{"x-request-id"})
	be, ibe := newBlockEncoder(), newBlockEncoder()
	d.Ingest(rec(101, DirEgress, 0, 1, be.encode(reqFields("GET", "/a")...)))
	resp := singleEvent(t, d.Ingest(rec(101, DirIngress, 0, 1, ibe.encode(
		hf(":status", "503"), hf("traceparent", peerChosenTraceparent), hf("x-request-id", "r-9")))))
	if resp.Details != "503\nx-request-id: r-9" || resp.Error != 503 {
		t.Fatalf("details = %q, error = %d", resp.Details, resp.Error)
	}
}

func TestAHeldGRPCResponseFromAPeerDropsItsTraceparent(t *testing.T) {
	d := New()
	be, ibe := newBlockEncoder(), newBlockEncoder()
	d.Ingest(rec(102, DirEgress, 0, 1, be.encode(reqFields("POST", "/pkg.Svc/Do", grpcType)...)))
	if evs := d.Ingest(rec(102, DirIngress, 0, 1, ibe.encode(
		hf(":status", "200"), grpcType, hf("traceparent", peerChosenTraceparent)))); len(evs) != 0 {
		t.Fatalf("held response emitted %d events", len(evs))
	}
	ev := singleEvent(t, d.Ingest(rec(102, DirIngress, 1, 1, ibe.encode(hf("grpc-status", "0")))))
	if ev.Details != "200\ngrpc-status: 0" {
		t.Fatalf("details = %q, want the status lines only", ev.Details)
	}
}

func TestAPeerRequestStillCarriesTheCallersTraceparent(t *testing.T) {
	d := New()
	be := newBlockEncoder()
	ev := singleEvent(t, d.Ingest(rec(103, DirIngress, 0, 1, be.encode(
		reqFields("GET", "/served", hf("traceparent", roundTripTraceParent))...))))
	assertTraceParentRecoverable(t, ev.Details)
}
