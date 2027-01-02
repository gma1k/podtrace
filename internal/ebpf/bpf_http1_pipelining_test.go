package ebpf

import (
	"strings"
	"testing"
)

func TestPipelinedRequestsQueueBehindTheOneBeingAnswered(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	for _, field := range []string{"u8 queued;", "u8 promoted;", "u8 carry_len;", "char carry[HTTP_CARRY_LEN];"} {
		if !strings.Contains(maps, field) {
			t.Errorf("struct http_req lacks %s", field)
		}
	}
	if block, ok := mapBlock(maps, "http_pipelines"); !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
		t.Fatal("http_pipelines must be an LRU map, so a connection that closed mid-pipeline cannot leak its queue")
	}
	if block, ok := mapBlock(maps, "http_pipeline_drops"); !ok || !strings.Contains(block, "BPF_MAP_TYPE_PERCPU_ARRAY") ||
		!strings.Contains(block, "HTTP_PIPELINE_DROP_REASONS") {
		t.Fatal("pipeline loss must be counted per reason")
	}
	text := bpfSource(t, "http.c")
	req := functionBody(t, text, "http_request_at")
	if !strings.Contains(req, "endpoint = http_enqueue(held, conn, now, method, buf, p);") {
		t.Fatal("a request arriving while one is unanswered must join the queue instead of being dropped")
	}
	if !strings.Contains(req, "if (held && held->queued)\n\t\t\tbpf_map_delete_elem(&http_pipelines, &conn);") {
		t.Fatal("a stale queue must be dropped when a fresh request replaces its head")
	}
	resp := functionBody(t, text, "http_response_at")
	promote := strings.Index(resp, "if (req->queued) {")
	answered := strings.Index(resp, "req->answered = 1;")
	if promote < 0 || answered < 0 || promote > answered {
		t.Fatal("a response must hand the connection to the next queued request before marking it answered")
	}
	if !strings.Contains(functionBody(t, text, "http_peer_spoke"), "!req->promoted") {
		t.Fatal("the body of an earlier response must not answer a promoted request")
	}
	if !strings.Contains(text, "oncpu_begin_thread_request(ONCPU_KIND_HTTP1, conn, 0, req->start_ns);") {
		t.Fatal("a server starting on a promoted request must charge its CPU to that request")
	}
}

func TestOnlyPipelinedResponsesPayForFraming(t *testing.T) {
	resp := functionBody(t, bpfSource(t, "http.c"), "http_response_at")
	scans := strings.Count(resp, "http_scan_message(")
	if scans != 2 {
		t.Fatalf("http_response_at scans %d times, want only for 1xx and for a connection with queued requests", scans)
	}
	queued := strings.Index(resp, "if (req->queued) {")
	if queued < 0 || strings.LastIndex(resp, "http_scan_message(") < queued {
		t.Fatal("a response is framed only while requests are queued behind it")
	}
}

func TestHTTPScanKeepsItsBufferIndexMasked(t *testing.T) {
	cb := functionBody(t, bpfSource(t, "http.c"), "http_scan_step")
	if strings.Count(cb, "barrier_var(") != 2 {
		t.Fatal("clang drops a mask it thinks a bounds check made redundant; both scan reads need barrier_var")
	}
	if !strings.Contains(cb, "return h1_scan_byte(&st->frame,") {
		t.Fatal("the traceparent scan must also walk the header block for framing")
	}
}

func TestHTTPParsersAreVerifiedOnce(t *testing.T) {
	text := bpfSource(t, "http.c")
	for _, fn := range []string{
		"__noinline int http_request_line_len(u32 read_len)",
		"__noinline int http_status_code(u32 read_len)",
		"__noinline int http_event_absorbed(s32 status_num)",
		"__noinline u64 http_frame_message(u64 base, u64 avail, u32 status, u32 flags)",
		"__noinline s64 http_request_at(u64 base_addr, u64 span, u32 transport, u64 conn, u64 peer_sk)",
		"__noinline s64 http_response_at(u64 base_addr, u64 span, u32 transport, u64 conn, u64 peer_sk)",
	} {
		if !strings.Contains(text, "\n"+fn) {
			t.Errorf("%s must stay a global function: a static one is re-verified at every call site and the program exceeds the verifier's budget", fn)
		}
	}
	for _, fn := range []string{"http_request_at", "http_response_at"} {
		body := functionBody(t, text, fn)
		if strings.Contains(body, "agg_absorbed(") || !strings.Contains(body, "http_event_absorbed(") {
			t.Errorf("%s must aggregate through the global http_event_absorbed, or kprobe_http_tcp_sendmsg exceeds the verifier's budget", fn)
		}
	}
	for _, fn := range []string{"http_request_at", "http_response_at"} {
		body := functionBody(t, text, fn)
		if strings.Contains(body, "emit_event(") || strings.Contains(body, "capture_user_stack(") ||
			!strings.Contains(body, "http_mark_emit_pending();") {
			t.Errorf("%s has no program context: it must leave the stack capture and ring buffer write to http_flush_event", fn)
		}
	}
	for _, fn := range []string{"http_emit_request_seq", "http_emit_response_seq"} {
		body := functionBody(t, text, fn)
		if strings.Count(body, "_at((u64)base") != strings.Count(body, "http_flush_event(") {
			t.Errorf("%s must flush the event after every parse, before the next one reuses the event slot", fn)
		}
		if strings.Count(body, "http_flush_event(ctx);") != 1 {
			t.Errorf("%s must capture the user stack only for the first message, as before", fn)
		}
	}
	for _, fn := range []string{"http_request_at", "http_response_at"} {
		if !strings.Contains(functionBody(t, text, fn), "span & 0xffffffffULL;\n\tbarrier_var(") {
			t.Errorf("%s must pin the unpacked length: clang otherwise passes the packed 64-bit span as the read size", fn)
		}
	}
}

func TestAPipelinedMessageMustStartAtAKnownBoundary(t *testing.T) {
	text := bpfSource(t, "http.c")
	req := functionBody(t, text, "http_request_at")
	check := strings.Index(req, "int at = h1_boundary_state(in_buffer, seq_known, held->req_boundary_known,")
	enqueue := strings.Index(req, "endpoint = http_enqueue(")
	if check < 0 || enqueue < 0 || check > enqueue {
		t.Fatal("a request arriving while one is unanswered may be its body; it can join the queue only where the previous request ended")
	}
	if strings.Count(req, "http_set_request_boundary(") != 2 {
		t.Fatal("every request, queued or dropped, must record where it ends")
	}
	resp := functionBody(t, text, "http_response_at")
	if !strings.Contains(resp, "int at = h1_boundary_state(in_buffer, seq_known, req->resp_boundary_known,") ||
		!strings.Contains(resp, "if (at == H1_OUT_OF_SYNC)\n\t\t\thttp_abandon_pipeline(req, conn, 1);") {
		t.Fatal("a promoted request may be answered only by a response that starts where the previous response ended")
	}
	if !strings.Contains(resp, "if (!h1_can_follow(framed, len, seq_known)) {") {
		t.Fatal("a response whose end cannot be followed must abandon the queue instead of promoting")
	}
	if !strings.Contains(bpfSource(t, "vmlinux.h"), "\tunsigned int write_seq;\n};") {
		t.Fatal("the stub vmlinux.h must declare tcp_sock.write_seq for builds without bpftool")
	}
	send := functionBody(t, text, "kprobe_http_tcp_sendmsg")
	if !strings.Contains(send, "tcp_write_seq(sk, &seq)") || !strings.Contains(send, "http_emit_request_seq(") {
		t.Fatal("plaintext sends must pass the stream position of their first byte")
	}
	if !strings.Contains(functionBody(t, text, "http_tcp_recvmsg_return"), "http_emit_response_seq(") {
		t.Fatal("plaintext reads must pass the stream position of their first byte")
	}
	if strings.Count(functionBody(t, text, "http_emit_request_seq"), "transport | HTTP_IN_BUFFER") != 1 ||
		strings.Count(functionBody(t, text, "http_emit_response_seq"), "transport | HTTP_IN_BUFFER") != 1 {
		t.Fatal("only messages reached by framing inside a buffer skip the stream position check")
	}
	resume := functionBody(t, text, "http_resume_offset")
	if !strings.Contains(resume, "if (!r || r->answered)") {
		t.Fatal("a read resumes at a boundary only while a request on the connection is still unanswered")
	}
}
