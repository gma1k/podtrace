//go:build linux

package probes

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func grpcFramerPrograms() *ebpf.Collection {
	return placeholderPrograms(
		"uprobe_grpc_go_write_header", "uprobe_grpc_go_server_headers", "uprobe_grpc_go_client_headers",
		"uprobe_grpc_go_framer_read", "uprobe_grpc_go_framer_write_headers")
}

func framerCalls(calls []attachCall) (framer, sites []attachCall) {
	for _, c := range calls {
		if c.symbol == "" {
			framer = append(framer, c)
		} else {
			sites = append(sites, c)
		}
	}
	return framer, sites
}

func TestAGRPCBinaryWithoutDWARFPairsByTheFramersItsProcessesUse(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4310, 4311)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "grpc_go_offsets")
	coll := grpcFramerPrograms()

	first := AttachGoGRPCProbes(coll, 4310)
	second := AttachGoProcessLayoutProbes(coll, 4311)

	framer, sites := framerCalls(f.calls)
	if len(framer) != 3 {
		t.Fatalf("framer attaches %+v, want both reads and the header write once", framer)
	}
	for _, c := range framer {
		if c.pid != 0 || c.cookie != 0 || c.addr == 0 {
			t.Errorf("framer site %+v, want one shared site at a file offset", c)
		}
	}
	if len(sites) != 6 {
		t.Fatalf("gRPC sites %+v, want three per process", sites)
	}
	if sites[0].cookie == sites[3].cookie || sites[0].pid != 4310 || sites[3].pid != 4311 {
		t.Errorf("sites %+v, want each process its own filtered layout", sites)
	}
	values := maps["grpc_go_offsets"].values
	if len(values) != 2 {
		t.Fatalf("published %v, want one entry per process", values)
	}
	for cookie, v := range values {
		if v != (grpcGoFieldOffsets{Flags: grpcGoTrackFramer}) {
			t.Errorf("cookie %#x holds %+v, want only the framer tracking flag", cookie, v)
		}
	}
	if len(first) != 6 || len(second) != 6 {
		t.Fatalf("links %d+%d, want the three framer holds and three sites each", len(first), len(second))
	}
	for _, l := range append(first, second...) {
		_ = l.Close()
	}
	for _, l := range f.links {
		if l.closed != 1 {
			t.Errorf("a link was closed %d times after its last holder", l.closed)
		}
	}
	if len(values) != 0 {
		t.Errorf("entries %v outlived their sites", values)
	}
}

func TestAGRPCBinaryFallsBackToTheTupleWhenTheHeaderWriteCannotBeProbed(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4312)
	writes := 0
	f := installFakeAttacher(t, func(c attachCall) error {
		if c.prog != nil && c.symbol == "" && c.pid == 0 && c.cookie == 0 {
			writes++
			if writes == 3 {
				return errors.New("no uprobe here")
			}
		}
		return nil
	})
	maps := withLayoutMaps(t, "grpc_go_offsets")

	links := AttachGoGRPCProbes(grpcFramerPrograms(), 4312)

	if len(links) != 3 {
		t.Fatalf("%d links, want only the three gRPC sites", len(links))
	}
	for _, l := range f.links[:2] {
		if l.closed != 1 {
			t.Errorf("framer read link closed %d times, want it released", l.closed)
		}
	}
	if len(maps["grpc_go_offsets"].values) != 0 {
		t.Errorf("published %v without a header write probe", maps["grpc_go_offsets"].values)
	}
	for _, l := range links {
		_ = l.Close()
	}
}

func TestAGRPCBinaryWithoutAFramerReadIsNotTracked(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4313)
	orig := grpcGoFramerReads
	grpcGoFramerReads = []string{"golang.org/x/net/http2.(*Framer).readNothing"}
	t.Cleanup(func() { grpcGoFramerReads = orig })
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "grpc_go_offsets")

	links := AttachGoGRPCProbes(grpcFramerPrograms(), 4313)

	framer, _ := framerCalls(f.calls)
	if len(framer) != 0 || len(links) != 3 {
		t.Fatalf("framer attaches %+v and %d links, want no tracking", framer, len(links))
	}
	if len(maps["grpc_go_offsets"].values) != 0 {
		t.Errorf("published %v without framer tracking", maps["grpc_go_offsets"].values)
	}
	for _, l := range links {
		_ = l.Close()
	}
}

func TestAGRPCBinaryWithItsOwnFramerOffsetsIsNotFramerTracked(t *testing.T) {
	processesRunning(t, grpcFixtureBinary(t), 4314)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "grpc_go_offsets")

	links := AttachGoGRPCProbes(grpcFramerPrograms(), 4314)

	for _, c := range f.calls {
		if !strings.Contains(c.symbol, "google.golang.org/grpc") {
			t.Errorf("attached %+v, want only the gRPC sites", c)
		}
	}
	for _, v := range maps["grpc_go_offsets"].values {
		if o := v.(grpcGoFieldOffsets); o.Flags != 0 || o.LoopyFramer == 0 {
			t.Errorf("published %+v, want the binary's own framer offsets", o)
		}
	}
	for _, l := range links {
		_ = l.Close()
	}
}
