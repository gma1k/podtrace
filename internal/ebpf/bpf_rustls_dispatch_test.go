package ebpf

import (
	"strings"
	"testing"
)

func TestRustlsWritesAreParsedWithTheAcceptedCount(t *testing.T) {
	text := bpfSource(t, "rustls.c")
	if strings.Contains(functionBody(t, text, "uprobe_rustls_write"), "RUSTLS_LEN(ctx)") {
		t.Fatal("uprobe_rustls_write parses the requested length; rustls may accept fewer bytes and the caller retries the rest")
	}
	ret := functionBody(t, text, "uretprobe_rustls_write")
	for _, want := range []string{"RUSTLS_RET_OK(ctx)", "RUSTLS_RET_COUNT(ctx)", "st->len = count;"} {
		if !strings.Contains(ret, want) {
			t.Errorf("uretprobe_rustls_write lacks %q", want)
		}
	}
}

func TestRustlsWritesAreKeyedByTheSocketTheyAreSentOn(t *testing.T) {
	text := bpfSource(t, "rustls.c")
	if !strings.Contains(text, "SEC(\"kprobe/tcp_sendmsg\")\nint kprobe_rustls_tcp_sendmsg(struct pt_regs *ctx)") {
		t.Fatal("a pending rustls write must be parsed at the thread's next tcp_sendmsg, which names its socket")
	}
	if !strings.Contains(functionBody(t, text, "kprobe_rustls_tcp_sendmsg"), "rustls_dispatch_write(ctx, key, sk, 1);") {
		t.Fatal("kprobe_rustls_tcp_sendmsg must key the write by the socket it is sent on")
	}
	if strings.Contains(functionBody(t, bpfSource(t, "http.c"), "kprobe_http_tcp_sendmsg"), "rustls") {
		t.Fatal("the rustls parse must stay out of kprobe_http_tcp_sendmsg; together they exceed the verifier's instruction limit")
	}
	dispatch := functionBody(t, text, "rustls_dispatch_write")
	if !strings.Contains(dispatch, "RUSTLS_WRITE_STALE_NS") {
		t.Error("a pending write whose socket send never came must expire rather than attach to a later send")
	}
	if !strings.Contains(functionBody(t, text, "rustls_write_begin"), "rustls_dispatch_write(ctx, key, rustls_last_sk(H2_DIR_EGRESS), 0);") {
		t.Error("a write still pending when the next one starts must be parsed, not overwritten")
	}
	for fn, call := range map[string]string{
		"uprobe_rustls_write":          "rustls_write_begin(ctx, 0);",
		"uprobe_rustls_write_vectored": "rustls_write_begin(ctx, 1);",
	} {
		if !strings.Contains(functionBody(t, text, fn), call) {
			t.Errorf("%s lacks %q", fn, call)
		}
	}
}

func TestRustlsWritesNeverTakeASocketAnotherConnectionOwns(t *testing.T) {
	text := bpfSource(t, "rustls.c")
	pick := functionBody(t, text, "rustls_write_sk")
	for _, want := range []string{
		"u8 foreign = owner && *owner != sink;",
		"return bound ? bound : foreign ? 0 : sk;",
		"if (bound && foreign)\n\t\treturn bound;",
	} {
		if !strings.Contains(pick, want) {
			t.Errorf("rustls_write_sk lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, text, "rustls_bound_sk"), "return owner && *owner == sink ? s : 0;") {
		t.Error("a binding counts only while the socket still names the same connection")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "h2.c"), "kprobe_h2_tcp_close"), "rustls_forget_sk(sk);") {
		t.Error("closing a socket must drop its rustls binding, or a reused address keeps the old one")
	}
	for _, name := range []string{"rustls_sink_sk", "rustls_sk_sink"} {
		block, ok := mapBlock(bpfSource(t, "maps.h"), name)
		if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
			t.Errorf("%s must be an LRU map", name)
		}
	}
}

func TestTCPPeerStashCarriesTheSocket(t *testing.T) {
	if !strings.Contains(bpfSource(t, "maps.h"), "u64 sk;\n};\nstruct {\n\t__uint(type, BPF_MAP_TYPE_LRU_HASH);\n\t__uint(max_entries, 4096);\n\t__type(key, struct pair_key);\n\t__type(value, struct tcp_peer);") {
		t.Fatal("struct tcp_peer must carry the socket pointer")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "network.c"), "stash_tcp_peer"), "peer.sk = (u64)sk;") {
		t.Fatal("stash_tcp_peer must record the socket pointer")
	}
}

func TestTCPCloseForgetsSocketKeyedTLSHTTP2State(t *testing.T) {
	body := functionBody(t, bpfSource(t, "h2.c"), "kprobe_h2_tcp_close")
	if !strings.Contains(body, "u64 scoped = process_scoped_id(sk);") || !strings.Contains(body, "h2_forget_conn(scoped);") {
		t.Fatal("rustls h2 state is keyed by the process-scoped socket; tcp_close must forget it too")
	}
}

func TestRustlsBorrowedPlaintextCountsOnlyWhenConsumed(t *testing.T) {
	text := bpfSource(t, "rustls.c")
	for _, fn := range []string{"uprobe_rustls_first_chunk", "uretprobe_rustls_first_chunk"} {
		if strings.Contains(functionBody(t, text, fn), "rustls_dispatch(") {
			t.Errorf("%s parses a chunk the application has not taken yet; the rest of it is borrowed again", fn)
		}
	}
	consume := functionBody(t, text, "uprobe_rustls_consume")
	for _, want := range []string{"count > st->len", "st->plain != rustls_pointee_key(RUSTLS_SELF(ctx))", "rustls_dispatch(ctx, (void *)base, count, sk, H2_DIR_INGRESS"} {
		if !strings.Contains(consume, want) {
			t.Errorf("uprobe_rustls_consume lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, text, "uretprobe_rustls_first_chunk"), "RUSTLS_RET_IN_SLOT(ctx, st->slot)") {
		t.Error("the chunk must be read only from the slot the function returned")
	}
}
