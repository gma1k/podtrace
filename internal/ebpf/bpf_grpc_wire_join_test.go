package ebpf

import (
	"strings"
	"testing"
)

func TestGRPCGoEventsNameTheConnectionAndStreamTheDecoderUses(t *testing.T) {
	text := bpfSource(t, "grpcgo.c")
	complete := functionBody(t, text, "grpc_go_complete")
	if strings.Count(complete, "e->l7_conn = wire;") != 2 || strings.Count(complete, "e->l7_stream = stream;") != 2 {
		t.Error("both the request and the response event must carry the wire connection and stream, or the call cannot be joined with the decoder's copy")
	}
	frame := functionBody(t, text, "grpc_go_process_frame")
	if !strings.Contains(frame, "grpc_go_reader_wire(ctx, conn)") {
		t.Error("headers a reader goroutine decodes must take the wire connection that goroutine last read")
	}
	header := functionBody(t, text, "uprobe_grpc_go_write_header")
	if !strings.Contains(header, "grpc_go_writer_wire(conn)") {
		t.Error("headers a writer sends must take the wire connection its transport's reader recorded")
	}
	if !strings.Contains(functionBody(t, text, "grpc_go_writer_wire"), "return bpf_map_lookup_elem(&h2_conns, &w) ? w : 0;") {
		t.Error("a transport address reused by a new connection must not name the closed one's wire connection")
	}
	reader := functionBody(t, text, "grpc_go_reader_wire")
	for _, want := range []string{"&go_reader_conns, &g", "&grpc_go_wire_conns, &conn"} {
		if !strings.Contains(reader, want) {
			t.Errorf("grpc_go_reader_wire lacks %q", want)
		}
	}
	for _, probe := range []string{
		"uprobe_grpc_go_write_header",
		"uprobe_grpc_go_server_headers",
		"uprobe_grpc_go_client_headers",
		"uprobe_grpc_go_framer_read",
	} {
		body := functionBody(t, text, probe)
		gate := strings.Index(body, "http_should_trace()")
		mark := strings.Index(body, "grpc_go_mark_process()")
		if gate < 0 || mark < gate {
			t.Errorf("%s must mark its process as grpc-go after the trace gate", probe)
		}
	}
}

func TestOnlyGRPCGoProcessesNoteWhichConnectionAGoroutineReads(t *testing.T) {
	h2 := bpfSource(t, "h2.c")
	note := functionBody(t, h2, "h2_note_go_reader")
	for _, want := range []string{
		"BPF_FUNC_task_pt_regs",
		"grpc_go_process_known()",
		"process_scoped_id(task_goroutine())",
		"bpf_map_lookup_elem(&go_tls_read_args, &key)",
		"go_reader_note(key, sk)",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("h2_note_go_reader lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, h2, "kprobe_h2_tcp_recvmsg"), "h2_note_go_reader((u64)PT_REGS_PARM1(ctx))") {
		t.Error("a plaintext read must note the socket its goroutine reads, the decoder's connection id")
	}
	read := functionBody(t, bpfSource(t, "gotls.c"), "uprobe_go_tls_read")
	if !strings.Contains(read, "if (grpc_go_process_known())") || !strings.Contains(read, "go_reader_note(key, st.conn)") {
		t.Error("a Go TLS read must note the tls.Conn its goroutine reads, the decoder's connection id")
	}
	helpers := bpfSource(t, "helpers.h")
	if !strings.Contains(functionBody(t, helpers, "go_reader_note"), "if (known && *known == conn)") {
		t.Error("go_reader_note must skip a write when the goroutine still reads the same connection")
	}
}

func TestGRPCWireJoinMapsAreBoundedLRU(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	for _, name := range []string{"go_reader_conns", "grpc_go_wire_conns", "grpc_go_procs"} {
		block, ok := mapBlock(maps, name)
		if !ok {
			t.Fatalf("map %s not declared", name)
		}
		if !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
			t.Errorf("%s must be an LRU so exited goroutines, connections and processes age out", name)
		}
	}
}

func TestTheEventRecordEndsWithTheL7ConnectionAndStream(t *testing.T) {
	text := bpfSource(t, "events.h")
	agg := strings.Index(text, "u8  _pad5[6];")
	conn := strings.Index(text, "u64 l7_conn;")
	stream := strings.Index(text, "u32 l7_stream;")
	pad := strings.Index(text, "u32 _pad6;")
	if agg < 0 || conn < agg || stream < conn || pad < stream {
		t.Error("struct event must end with l7_conn, l7_stream and _pad6 after _pad5, where the parser's V10 layout reads them")
	}
}
