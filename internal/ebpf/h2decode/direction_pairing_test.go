package h2decode

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestIngressOnlyStatusDoesNotAnswerAnIngressRequest(t *testing.T) {
	d := New()
	enc := newBlockEncoder()
	req := enc.encode(reqFields("GET", "/admin")...)
	reqEv := singleEvent(t, d.Ingest(rec(7, DirIngress, 0, 1, req)))
	if reqEv.Type != events.EventHTTPReq {
		t.Fatalf("type = %v, want EventHTTPReq", reqEv.Type)
	}

	forged := enc.encode(hf(":status", "503"))
	if evs := d.Ingest(rec(7, DirIngress, 1, 1, forged)); len(evs) != 0 {
		t.Fatalf("a :status block from the request's own direction produced %d events: %+v", len(evs), evs[0])
	}
	if got := d.Stats().RoleConflicts; got != 1 {
		t.Fatalf("RoleConflicts = %d, want 1", got)
	}

	answer := newBlockEncoder().encode(hf(":status", "200"))
	resp := singleEvent(t, d.Ingest(rec(7, DirEgress, 0, 1, answer)))
	if resp.Target != "GET /admin" || resp.Error != 0 {
		t.Fatalf("real response target=%q error=%d, want GET /admin and no error", resp.Target, resp.Error)
	}
}

func TestPrefacePinnedRequestSideDropsStatusBlocks(t *testing.T) {
	d := New()
	r := rec(8, DirIngress, 0, 1, newBlockEncoder().encode(hf(":status", "503")))
	r.Flags |= flagRequestSide
	if evs := d.Ingest(r); len(evs) != 0 {
		t.Fatalf("a :status block on the side that sent the preface produced %d events", len(evs))
	}
	if got := d.Stats().RoleConflicts; got != 1 {
		t.Fatalf("RoleConflicts = %d, want 1", got)
	}
}

func TestPrefacePinnedResponseSideDropsPathBlocks(t *testing.T) {
	d := New()
	r := rec(9, DirEgress, 0, 1, newBlockEncoder().encode(reqFields("GET", "/forged")...))
	r.Flags |= flagResponseSide
	if evs := d.Ingest(r); len(evs) != 0 {
		t.Fatalf("a :path block on the responding side produced %d events", len(evs))
	}
	if got := d.Stats().RoleConflicts; got != 1 {
		t.Fatalf("RoleConflicts = %d, want 1", got)
	}
}

func TestPrefacePinnedSidesKeepRealTrafficFlowing(t *testing.T) {
	d := New()
	req := rec(10, DirIngress, 0, 3, newBlockEncoder().encode(reqFields("POST", "/orders")...))
	req.Flags |= flagRequestSide
	if ev := singleEvent(t, d.Ingest(req)); ev.Type != events.EventHTTPReq || ev.HTTPRole() != events.HTTPRoleServer {
		t.Fatalf("request type=%v role=%v, want a served request", ev.Type, ev.HTTPRole())
	}
	resp := rec(10, DirEgress, 0, 3, newBlockEncoder().encode(hf(":status", "502")))
	resp.Flags |= flagResponseSide
	ev := singleEvent(t, d.Ingest(resp))
	if ev.Target != "POST /orders" || ev.Error != 502 {
		t.Fatalf("response target=%q error=%d, want POST /orders and 502", ev.Target, ev.Error)
	}
	if got := d.Stats().RoleConflicts; got != 0 {
		t.Fatalf("RoleConflicts = %d, want 0", got)
	}
}

func TestRestartedDirectionCannotAnswerItsOwnRequest(t *testing.T) {
	d := New()
	singleEvent(t, d.Ingest(rec(11, DirIngress, 0, 1, newBlockEncoder().encode(reqFields("GET", "/admin")...))))
	singleEvent(t, d.Ingest(rec(11, DirIngress, 1, 3, newBlockEncoder().encode(reqFields("GET", "/other")...))))

	ev := singleEvent(t, d.Ingest(rec(11, DirIngress, 0, 1, newBlockEncoder().encode(hf(":status", "503")))))
	if ev.Target == "GET /admin" || ev.LatencyNS != 0 {
		t.Fatalf("a restarted direction paired its own :status with its request: target=%q latency=%d", ev.Target, ev.LatencyNS)
	}
}

func TestGRPCTrailersFromTheRequestSideDoNotFinishAHeldResponse(t *testing.T) {
	d := New()
	req := newBlockEncoder().encode(reqFields("POST", "/pkg.Svc/Call", hf("content-type", "application/grpc"))...)
	singleEvent(t, d.Ingest(rec(12, DirEgress, 0, 1, req)))
	head := newBlockEncoder().encode(hf(":status", "200"), hf("content-type", "application/grpc"))
	if evs := d.Ingest(rec(12, DirIngress, 0, 1, head)); len(evs) != 0 {
		t.Fatalf("response HEADERS of a gRPC call must be held, got %d events", len(evs))
	}
	if ev := d.finishHeldGRPCLocked(rec(12, DirEgress, 1, 1, nil), "13"); ev != nil {
		t.Fatalf("trailers from the request side finished the held response: %+v", ev)
	}
	trailers := newBlockEncoder().encode(hf("grpc-status", "13"))
	ev := singleEvent(t, d.Ingest(rec(12, DirIngress, 1, 1, trailers)))
	if ev.Target != "POST /pkg.Svc/Call" || ev.Error != 13 {
		t.Fatalf("held response target=%q error=%d, want the call with grpc-status 13", ev.Target, ev.Error)
	}
}

func TestGRPCTrailersOnTheRequestSideAreARoleConflict(t *testing.T) {
	d := New()
	req := newBlockEncoder().encode(reqFields("POST", "/pkg.Svc/Call", hf("content-type", "application/grpc"))...)
	singleEvent(t, d.Ingest(rec(13, DirEgress, 0, 1, req)))
	trailers := newBlockEncoder().encode(hf("grpc-status", "13"))
	if evs := d.Ingest(rec(13, DirEgress, 1, 1, trailers)); len(evs) != 0 {
		t.Fatalf("grpc-status from the requesting side produced %d events: %+v", len(evs), evs[0])
	}
	if got := d.Stats().RoleConflicts; got != 1 {
		t.Fatalf("RoleConflicts = %d, want 1", got)
	}
}

func TestKernelSkippedBlockResetsAssemblyAndHPACK(t *testing.T) {
	d := New()
	enc := newBlockEncoder()
	first := enc.encode(reqFields("GET", "/huge")...)
	part := rec(13, DirEgress, 0, 1, first[:len(first)/2])
	part.Flags = 0
	if evs := d.Ingest(part); len(evs) != 0 {
		t.Fatalf("a partial block produced %d events", len(evs))
	}
	marker := rec(13, DirEgress, 1, 1, nil)
	marker.Flags = flagSkipped | flagEndHeaders
	if evs := d.Ingest(marker); len(evs) != 0 {
		t.Fatalf("a skip marker produced %d events", len(evs))
	}
	if got := d.Stats().KernelSheds; got != 1 {
		t.Fatalf("KernelSheds = %d, want 1", got)
	}

	next := newBlockEncoder().encode(reqFields("GET", "/after")...)
	ev := singleEvent(t, d.Ingest(rec(13, DirEgress, 2, 3, next)))
	if ev.Target != "GET /after" {
		t.Fatalf("block after a skip decoded as %q, want GET /after", ev.Target)
	}
}

func TestKernelSkipMarkerWithoutEndHeadersKeepsDiscarding(t *testing.T) {
	d := New()
	marker := rec(14, DirEgress, 0, 1, nil)
	marker.Flags = flagSkipped
	d.Ingest(marker)
	tail := rec(14, DirEgress, 1, 1, newBlockEncoder().encode(reqFields("GET", "/tail")...))
	if evs := d.Ingest(tail); len(evs) != 0 {
		t.Fatalf("the rest of a skipped block decoded into %d events", len(evs))
	}
	ev := singleEvent(t, d.Ingest(rec(14, DirEgress, 2, 3, newBlockEncoder().encode(reqFields("GET", "/next")...))))
	if ev.Target != "GET /next" {
		t.Fatalf("target = %q, want GET /next", ev.Target)
	}
}

func TestFitsRole(t *testing.T) {
	cases := []struct {
		own, other, want uint8
		fits             bool
	}{
		{roleUnknown, roleUnknown, roleRequest, true},
		{roleRequest, roleUnknown, roleRequest, true},
		{roleRequest, roleUnknown, roleResponse, false},
		{roleUnknown, roleResponse, roleRequest, true},
		{roleUnknown, roleResponse, roleResponse, false},
		{roleResponse, roleRequest, roleResponse, true},
	}
	for _, tc := range cases {
		if got := fitsRole(tc.own, tc.other, tc.want); got != tc.fits {
			t.Errorf("fitsRole(%d, %d, %d) = %v, want %v", tc.own, tc.other, tc.want, got, tc.fits)
		}
	}
}

func TestRecordSideFollowsKernelFlags(t *testing.T) {
	cases := map[uint8]uint8{
		0:                                roleUnknown,
		flagRequestSide:                  roleRequest,
		flagResponseSide:                 roleResponse,
		flagRequestSide | flagEndHeaders: roleRequest,
	}
	for flags, want := range cases {
		if got := (&RawRecord{Flags: flags}).side(); got != want {
			t.Errorf("side(%#x) = %d, want %d", flags, got, want)
		}
	}
}
