package ebpf

import (
	"strings"
	"testing"
)

func TestAStreamClosedWithoutAResponseEndsItsRequest(t *testing.T) {
	src := bpfSource(t, "nghttp3.c")
	if !strings.Contains(src, "SEC(\"uprobe/nghttp3_conn_close_stream\")\nint uprobe_nghttp3_close_stream(struct pt_regs *ctx)") {
		t.Fatal("nghttp3_conn_close_stream must be hooked")
	}
	probe := functionBody(t, src, "uprobe_nghttp3_close_stream")
	gate := strings.Index(probe, "if (!http_should_trace())")
	abandon := strings.Index(probe, "h3_adapter_abandon((u64)PT_REGS_PARM1(ctx), (u64)PT_REGS_PARM2(ctx));")
	if gate < 0 || abandon < gate {
		t.Error("the close probe must check the target before touching shared state")
	}
	body := functionBody(t, src, "h3_adapter_abandon")
	arrival := strings.Index(body, "if (st->flags == H3_ADAPTER_KIND_ARRIVAL) {")
	finish := strings.Index(body, "oncpu_finish_thread_request(ONCPU_KIND_H3, conn, st->timestamp, st->latency_ns);")
	server := strings.Index(body, "h3_adapter_emit(st, 0, H3_TXN_F_RESP_ONLY | H3_TXN_F_ABORTED, 0);")
	client := strings.Index(body, "h3_adapter_emit(st, 1, H3_TXN_F_ABORTED, 0);")
	done := strings.Index(body, "h3_adapter_stream_finished(&k, conn);")
	if arrival < 0 || finish < arrival || server < finish || client < server || done < client {
		t.Fatal("an unanswered server stream must end its on-CPU request and ship as aborted, an unanswered client request too, and then the stream is finished")
	}
	if !strings.Contains(body, "h3_adapter_live_stream(&k, conn)") {
		t.Error("only a record from the live connection may be abandoned")
	}
}

func TestADeletedConnectionEndsItsRequests(t *testing.T) {
	src := bpfSource(t, "nghttp3.c")
	for file, fn := range map[string]string{"nghttp3.c": "uprobe_nghttp3_conn_del", "quiche.c": "uprobe_quiche_h3_conn_free"} {
		if !strings.Contains(functionBody(t, bpfSource(t, file), fn), "h3_adapter_conn_freed(conn);") {
			t.Errorf("%s must end the connection in the shared adapter state", fn)
		}
	}
	del := functionBody(t, src, "h3_adapter_conn_freed")
	abandon := strings.Index(del, "h3_adapter_abandon_conn_request(conn);")
	epoch := strings.Index(del, "bpf_map_update_elem(&h3_conn_epoch, &ck, &epoch, BPF_ANY);")
	if abandon < 0 || epoch < abandon {
		t.Error("a freed connection must end the connection's open request before it marks the connection deleted")
	}
	live := functionBody(t, src, "h3_adapter_live_stream")
	if !strings.Contains(live, "if (deleted && st->timestamp <= deleted) {\n\t\tbpf_map_delete_elem(&h3_adapter_streams, k);") {
		t.Error("a record older than its connection's deletion must be dropped, so a reused address starts clean")
	}
	for _, fn := range []string{"h3_adapter_first_inbound", "h3_adapter_respond"} {
		if !strings.Contains(functionBody(t, src, fn), "h3_adapter_live_stream(&k, conn)") {
			t.Errorf("%s must ignore a record left by a deleted connection", fn)
		}
	}
}

func TestOnCPUAttributionStopsAtADeletedHTTP3Connection(t *testing.T) {
	header := bpfSource(t, "oncpu.h")
	live := functionBody(t, header, "oncpu_h3_request_live")
	deleted := strings.Index(live, "if (deleted && *deleted >= correlation_id)\n\t\treturn 0;")
	arrival := strings.Index(live, "st->flags == H3_ADAPTER_KIND_ARRIVAL && st->timestamp == correlation_id")
	if deleted < 0 || arrival < deleted {
		t.Fatal("an HTTP/3 request is live only while its arrival record stands and its connection was not deleted after it began")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "oncpu.c"), "oncpu_thread_live"), "return oncpu_h3_request_live(r->conn, r->stream, correlation_id);") {
		t.Error("samples must stop being charged to an HTTP/3 request once it is over")
	}
}
