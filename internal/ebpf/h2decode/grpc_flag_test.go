package h2decode

import "testing"

func TestEveryEventOfAGRPCCallIsMarked(t *testing.T) {
	evs := grpcCall(t, New(), 80, "0")
	if len(evs) != 2 {
		t.Fatalf("got %d events, want the request and the response", len(evs))
	}
	for _, ev := range evs {
		if !ev.GRPC {
			t.Errorf("%s event of a gRPC call is not marked as gRPC", ev.TypeString())
		}
	}
}

func TestTrailersOnlyAndUnpairedGRPCResponsesAreMarked(t *testing.T) {
	trailersOnly := newBlockEncoder().encode(hf(":status", "200"), grpcType, hf("grpc-status", "5"))
	if ev := singleEvent(t, New().Ingest(rec(81, DirEgress, 0, 1, trailersOnly))); !ev.GRPC {
		t.Error("a Trailers-Only response is not marked as gRPC")
	}
	trailers := newBlockEncoder().encode(hf("grpc-status", "0"))
	if ev := singleEvent(t, New().Ingest(rec(82, DirEgress, 0, 1, trailers))); !ev.GRPC {
		t.Error("unpaired gRPC trailers are not marked as gRPC")
	}
}

func TestAPlainHTTP2ExchangeIsNotMarkedAsGRPC(t *testing.T) {
	d := New()
	evs := d.Ingest(rec(83, DirIngress, 0, 1, newBlockEncoder().encode(reqFields("GET", "/cart")...)))
	evs = append(evs, d.Ingest(rec(83, DirEgress, 0, 1, newBlockEncoder().encode(hf(":status", "200"))))...)
	if len(evs) != 2 {
		t.Fatalf("got %d events, want 2", len(evs))
	}
	for _, ev := range evs {
		if ev.GRPC {
			t.Errorf("plain %s event marked as gRPC", ev.TypeString())
		}
	}
}
