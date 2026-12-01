package h2decode

import (
	"strings"
	"testing"
)

func cgroupRec(conn uint64, cgroup uint64, dir uint8, seq, stream uint32, block []byte) *RawRecord {
	r := rec(conn, dir, seq, stream, block)
	r.CgroupID = cgroup
	return r
}

func openRequests(d *Decoder, conn, cgroup uint64, count int, path string) {
	be := newBlockEncoder()
	for i := 0; i < count; i++ {
		d.Ingest(cgroupRec(conn, cgroup, DirEgress, uint32(i), uint32(2*i+1), be.encode(reqFields("GET", path)...)))
	}
}

func TestStreamCorrelationsAreChargedToRetainedBytes(t *testing.T) {
	d := New()
	base := d.Stats().RetainedBytes
	openRequests(d, 1, 10, 4, "/"+strings.Repeat("p", 1000))
	held := d.Stats().RetainedBytes - base - d.retainedBytes
	if held < 4*(pendingReqOverhead+1000) {
		t.Fatalf("4 open requests with 1000-byte paths charged %d bytes", held)
	}
	if d.streamBytes != held || d.streamGroups[10].bytes != held {
		t.Fatalf("stream bytes %d, group bytes %d, want both %d", d.streamBytes, d.streamGroups[10].bytes, held)
	}
	resp := newBlockEncoder()
	for i := 0; i < 4; i++ {
		d.Ingest(cgroupRec(1, 10, DirIngress, uint32(i), uint32(2*i+1), resp.encode(hf(":status", "200"))))
	}
	if d.streamBytes != 0 || len(d.streamGroups) != 0 || d.Stats().RetainedBytes != d.retainedBytes {
		t.Fatalf("answered requests left %d stream bytes in %d groups", d.streamBytes, len(d.streamGroups))
	}
}

func TestAHeldResponseIsChargedWithTheRequest(t *testing.T) {
	d := New()
	be := newBlockEncoder()
	d.Ingest(cgroupRec(1, 10, DirEgress, 0, 1, be.encode(reqFields("POST", "/svc/M", hf("content-type", "application/grpc"))...)))
	before := d.streamBytes
	resp := newBlockEncoder()
	d.Ingest(cgroupRec(1, 10, DirIngress, 0, 1, resp.encode(hf(":status", "200"), hf("content-type", "application/grpc"))))
	req := d.streams[streamKey{conn: 1, stream: 1}]
	if req == nil || req.held == nil {
		t.Fatal("the gRPC response must be held for its trailers")
	}
	if d.streamBytes-before < heldEventOverhead {
		t.Fatalf("holding the response added %d bytes, want at least the event", d.streamBytes-before)
	}
	if req.cost != req.retainedCost() || d.streamBytes != req.cost {
		t.Fatalf("charged %d, stream holds %d", d.streamBytes, req.retainedCost())
	}
}

func TestTheStreamBudgetIsTakenFromTheHeaviestCgroup(t *testing.T) {
	d := New()
	openRequests(d, 2, 20, 3, "/quiet")
	d.maxStreamBytes = d.streamBytes + 40*(pendingReqOverhead+pathMax)
	openRequests(d, 1, 10, 200, "/"+strings.Repeat("f", pathMax))
	if d.streamBytes > d.maxStreamBytes {
		t.Fatalf("stream bytes %d over the budget %d", d.streamBytes, d.maxStreamBytes)
	}
	if d.Stats().BudgetSheds == 0 {
		t.Fatal("the flood must have been shed")
	}
	if got := d.streamGroups[20].order.Len(); got != 3 {
		t.Fatalf("the quiet cgroup kept %d of its 3 requests", got)
	}
	resp := newBlockEncoder()
	answer := cgroupRec(2, 20, DirIngress, 0, 1, resp.encode(hf(":status", "200")))
	answer.Timestamp = 5_000
	ev := singleEvent(t, d.Ingest(answer))
	if ev.Target != "GET /quiet" || ev.LatencyNS != 4_000 {
		t.Fatalf("quiet response lost its request: target %q latency %d", ev.Target, ev.LatencyNS)
	}
}

func TestTheStreamBoundIsTakenFromTheCgroupWithMostStreams(t *testing.T) {
	d := New()
	d.maxStreams = 16
	openRequests(d, 2, 20, 2, "/quiet")
	openRequests(d, 1, 10, 100, "/flood")
	if len(d.streams) != d.maxStreams {
		t.Fatalf("%d streams, want the bound %d", len(d.streams), d.maxStreams)
	}
	if got := d.streamGroups[20].order.Len(); got != 2 {
		t.Fatalf("the quiet cgroup kept %d of its 2 requests", got)
	}
	if got := d.Stats().StreamEvictions; got != 100+2-16 {
		t.Fatalf("stream evictions = %d, want %d", got, 100+2-16)
	}
}

func TestAHeldResponseShedByTheBudgetIsStillCounted(t *testing.T) {
	d := New()
	be := newBlockEncoder()
	d.Ingest(cgroupRec(1, 10, DirEgress, 0, 1, be.encode(reqFields("POST", "/svc/M", hf("content-type", "application/grpc"))...)))
	d.maxStreamBytes = d.streamBytes
	resp := newBlockEncoder()
	ev := singleEvent(t, d.Ingest(cgroupRec(1, 10, DirIngress, 0, 1, resp.encode(hf(":status", "200"), hf("content-type", "application/grpc")))))
	if ev.Target != "POST /svc/M" || ev.Details != "200" {
		t.Fatalf("event = %q %q, want the shed held response released", ev.Target, ev.Details)
	}
	if len(d.streams) != 0 || d.streamBytes != 0 || len(d.streamGroups) != 0 {
		t.Fatalf("over-budget stream kept: %d streams, %d bytes", len(d.streams), d.streamBytes)
	}
}

func TestTouchingAStreamMovesItBehindItsCgroupPeers(t *testing.T) {
	d := New()
	openRequests(d, 1, 10, 2, "/a")
	first := d.streams[streamKey{conn: 1, stream: 1}]
	d.touchStreamLocked(first)
	if d.streamGroups[10].order.Back().Value.(*pendingReq) != first || d.streamOrder.Back().Value.(*pendingReq) != first {
		t.Fatal("a touched stream must become the most recently used, overall and in its cgroup")
	}
}
