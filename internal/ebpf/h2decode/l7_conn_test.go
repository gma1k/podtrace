package h2decode

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestEveryDecodedEventNamesItsConnectionAndStream(t *testing.T) {
	d := New()
	reqEnc, respEnc := newBlockEncoder(), newBlockEncoder()
	const conn, stream = 0xc0ffee, 7
	grpc := hf("content-type", "application/grpc")
	got := []*events.Event{
		singleEvent(t, d.Ingest(rec(conn, DirIngress, 0, stream, reqEnc.encode(reqFields("POST", "/pkg.Svc/Do", grpc)...)))),
	}
	if evs := d.Ingest(rec(conn, DirEgress, 0, stream, respEnc.encode(hf(":status", "200"), grpc))); len(evs) != 0 {
		t.Fatalf("the gRPC response was not held for its trailers: %v", evs)
	}
	got = append(got, singleEvent(t, d.Ingest(rec(conn, DirEgress, 1, stream, respEnc.encode(hf("grpc-status", "0"))))))
	got = append(got, singleEvent(t, d.Ingest(rec(conn, DirEgress, 2, stream+2, respEnc.encode(hf(":status", "200"))))))
	for i, want := range []uint32{stream, stream, stream + 2} {
		if got[i].L7Conn != conn || got[i].L7Stream != want {
			t.Errorf("%v %q has L7Conn %#x and L7Stream %d, want %#x and %d",
				got[i].Type, got[i].Target, got[i].L7Conn, got[i].L7Stream, conn, want)
		}
	}
}

func TestOnlyEventsThatCouldNotNameTheirCallAreAnonymous(t *testing.T) {
	for _, tc := range []struct {
		ev   *events.Event
		want bool
	}{
		{nil, false},
		{&events.Event{Type: events.EventHTTPReq, Target: "POST " + unknownPathPlaceholder}, true},
		{&events.Event{Type: events.EventHTTPResp, Target: "POST " + unknownPathPlaceholder, CorrelationID: 9}, true},
		{&events.Event{Type: events.EventHTTPResp, Target: "200"}, true},
		{&events.Event{Type: events.EventHTTPReq, Target: "POST /pkg.Svc/Do"}, false},
		{&events.Event{Type: events.EventHTTPResp, Target: "POST /pkg.Svc/Do", CorrelationID: 9}, false},
	} {
		if got := IsAnonymous(tc.ev); got != tc.want {
			t.Errorf("IsAnonymous(%+v) = %v, want %v", tc.ev, got, tc.want)
		}
	}
}
