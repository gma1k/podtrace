package ebpf

import (
	"strings"
	"testing"
)

func TestGRPCGoFramerTrackingKeysByProcessScopedGoroutineAndFramer(t *testing.T) {
	text := bpfSource(t, "grpcgo.c")
	if !strings.Contains(functionBody(t, text, "grpc_go_goroutine"), "process_scoped_id(GRPC_GO_GOROUTINE(ctx))") {
		t.Error("goroutine keys must be process scoped so two pods' goroutine pointers do not collide")
	}
	read := functionBody(t, text, "uprobe_grpc_go_framer_read")
	for _, want := range []string{"http_should_trace()", "process_scoped_id(GRPC_GO_RECV(ctx))", "&grpc_go_reader_framers, &g"} {
		if !strings.Contains(read, want) {
			t.Errorf("uprobe_grpc_go_framer_read lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, text, "grpc_go_reader_conn"), "grpc_go_conn_from_tuple()") {
		t.Error("a reader goroutine with no framer seen yet must still fall back to the tuple")
	}
	conn := functionBody(t, text, "grpc_go_conn")
	if !strings.Contains(conn, "GRPC_GO_TRACK_FRAMER") || !strings.Contains(conn, "grpc_go_reader_conn(ctx)") {
		t.Error("grpc_go_conn does not take a tracked binary's reader conn from its goroutine's framer")
	}
}

func TestGRPCGoTrackedHeaderWritesPairOnTheFramerTheyAreWrittenTo(t *testing.T) {
	text := bpfSource(t, "grpcgo.c")
	header := functionBody(t, text, "uprobe_grpc_go_write_header")
	if !strings.Contains(header, "grpc_go_tracks_framer(ctx)") || !strings.Contains(header, "grpc_go_defer(") {
		t.Error("a tracked writeHeader must defer its fields to the WriteHeaders call that names the framer")
	}
	deferred := functionBody(t, text, "grpc_go_defer")
	if !strings.Contains(deferred, "bpf_map_delete_elem(&grpc_go_pending_headers, &g)") {
		t.Error("a header with nothing to pair must clear the goroutine's pending entry, not leave an older one")
	}
	write := functionBody(t, text, "uprobe_grpc_go_framer_write_headers")
	for _, want := range []string{
		"scratch_claim(SCRATCH_OWNER_GRPC_GO)",
		"u64 conn = process_scoped_id(GRPC_GO_RECV(ctx))",
		"grpc_go_complete(ctx, pending, 0, conn, grpc_go_writer_wire(conn))",
		"bpf_map_delete_elem(&grpc_go_pending_headers, &g)",
	} {
		if !strings.Contains(write, want) {
			t.Errorf("uprobe_grpc_go_framer_write_headers lacks %q", want)
		}
	}
}

func TestGRPCGoFramerTrackingMapsAreBoundedLRU(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	for _, name := range []string{"grpc_go_reader_framers", "grpc_go_pending_headers"} {
		block, ok := mapBlock(maps, name)
		if !ok {
			t.Fatalf("map %s not declared", name)
		}
		if !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") || !strings.Contains(block, "__type(key, u64)") {
			t.Errorf("%s must be an LRU keyed by a u64 so exited goroutines age out", name)
		}
	}
}
