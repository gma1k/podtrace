package ebpf

import (
	"os/exec"
	"strings"
	"testing"
)

const l7RulesHarness = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "h2_frame.h"
#include "l7_rules.h"
#include "pool_rules.h"

static unsigned long long num(const char *s)
{
	return strtoull(s, NULL, 10);
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		char *f[7] = {0};
		int n = 0;
		for (char *tok = argv[i]; tok && n < 7; n++) {
			f[n] = tok;
			tok = strchr(tok, ',');
			if (tok)
				*tok++ = '\0';
		}
		int r = 0;
		switch (f[0][0]) {
		case 'p':
			r = h2_preface_allowed_state(num(f[1]), num(f[2]), num(f[3]), num(f[4]), num(f[5]), num(f[6]));
			break;
		case 's':
			r = h2_payload_consumed_with_header(num(f[1]), num(f[2]), num(f[3]));
			break;
		case 'h':
			r = http_req_holds_conn_state(num(f[1]), num(f[2]), num(f[3]), num(f[4]), num(f[5]));
			break;
		case 'r':
			r = http_response_matches(num(f[1]), num(f[2]), num(f[3]));
			break;
		case 'm':
			r = mc_status_error(num(f[1]), (int)num(f[2])) != 0;
			break;
		case 'x':
			r = mc_is_miss(num(f[1]), (int)num(f[2]));
			break;
		case 'q':
			r = go_pool_would_queue((long long)num(f[1]), (long long)num(f[2]), (long long)num(f[3]));
			break;
		case 'a':
			r = h2_adopt_allowed(num(f[1]), num(f[2]), num(f[3]), num(f[4]));
			break;
		case 'd':
			r = h2_conn_side(num(f[1]), num(f[2])) == (int)num(f[3]);
			break;
		case 'f':
			r = h2_prefaced_state(num(f[1]), num(f[2]), num(f[3])) == num(f[4]);
			break;
		case 'w':
			r = h2_awaits_preface(num(f[1]));
			break;
		case 'k':
			r = h2_block_prefix_len(num(f[1]), num(f[2])) == num(f[3]);
			break;
		case 'b':
			r = h2_block_fits(num(f[1]), num(f[2]));
			break;
		case 'c':
			r = h2_cgroup_admits(num(f[1]), num(f[2]), num(f[3]), num(f[4]));
			break;
		}
		putchar(r ? '1' : '0');
	}
	putchar('\n');
	return 0;
}
`

type l7RuleCase struct {
	name string
	args string
	want bool
}

func runL7Rules(t *testing.T, cases []l7RuleCase) {
	t.Helper()
	bin := buildNativeHarness(t, l7RulesHarness)
	args := make([]string, len(cases))
	for i, tc := range cases {
		args[i] = tc.args
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatalf("run harness: %v", err)
	}
	got := strings.TrimSpace(string(out))
	if len(got) != len(cases) {
		t.Fatalf("harness returned %d results for %d cases: %q", len(got), len(cases), got)
	}
	for i, tc := range cases {
		if (got[i] == '1') != tc.want {
			t.Errorf("%s (%s) = %c, want %v", tc.name, tc.args, got[i], tc.want)
		}
	}
}

func TestH2PrefaceIsHonouredOnlyAtAFrameBoundary(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"fresh direction", "p,0,0,0,0,0,0", true},
		{"walked direction at a frame boundary", "p,0,0,0,0,0,1", true},
		{"direction joined after the other side spoke", "p,0,0,0,0,1,0", true},
		{"inside a DATA payload", "p,4096,0,0,0,0,1", false},
		{"inside a payload of a fresh state", "p,1,0,0,0,0,0", false},
		{"inside a split frame header", "p,0,4,0,0,0,1", false},
		{"inside trailing padding", "p,0,0,7,0,0,1", false},
		{"before a pad length byte", "p,0,0,0,1,0,1", false},
		{"desynced after walking", "p,0,0,0,0,1,1", false},
	})
}

func TestH2SmallFramesShareOneWalkStep(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"ping fully in buffer", "s,6,8,100", true},
		{"empty data frame", "s,0,0,0", true},
		{"window update at buffer end", "s,8,4,4", true},
		{"data payload continues in the next read", "s,0,4096,100", false},
		{"headers are walked for their fragments", "s,1,10,100", false},
		{"continuation is walked for its fragments", "s,9,10,100", false},
	})
}

func TestHTTPPendingRequestHoldsTheConnection(t *testing.T) {
	const now = "100000000000"
	const fresh = "99000000000"
	const stale = "80000000000"
	runL7Rules(t, []l7RuleCase{
		{"unanswered request blocks a body chunk in its own direction", "h,1,0," + fresh + ",1," + now, true},
		{"answered request lets the next request in", "h,1,1," + fresh + ",1," + now, false},
		{"request-looking bytes from the response direction", "h,1,0," + fresh + ",0," + now, true},
		{"reflected request after the response was sent", "h,1,1," + fresh + ",0," + now, true},
		{"stale unanswered request is replaced", "h,1,0," + stale + ",1," + now, false},
		{"stale role is replaced by a reused connection id", "h,1,1," + stale + ",0," + now, false},
	})
}

func TestHTTPResponseMustTravelOppositeTheRequest(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"server answers an inbound request", "r,0,1,0", true},
		{"client receives the answer to its request", "r,0,0,1", true},
		{"request body forged as a response", "r,0,1,1", false},
		{"response body forged as a second response", "r,1,1,0", false},
	})
}

func TestMemcachedMissIsNotAnError(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"get hit", "m,1,0", false},
		{"get miss", "m,1,16", false},
		{"get end marker", "m,1,21", false},
		{"get connection failure", "m,1,3", true},
		{"get timeout", "m,1,31", true},
		{"set stored", "m,2,15", false},
		{"set buffered", "m,2,32", false},
		{"set notfound is a failure", "m,2,16", true},
		{"set server error", "m,2,10", true},
		{"delete of a missing key", "m,3,16", false},
		{"delete deleted", "m,3,22", false},
		{"delete write failure", "m,3,5", true},
	})
}

func TestH2PrefaceResetIsGatedOnFrameState(t *testing.T) {
	body := functionBody(t, bpfSource(t, "h2.c"), "h2_walk_prepare")
	if !strings.Contains(body, "if (pfx && h2_preface_allowed(fs)) {") {
		t.Fatal("a client preface must only reset the connection at a frame boundary, never inside a payload")
	}
	if strings.Contains(body, "pfx == 2 ||") {
		t.Fatal("the full preface must not bypass the frame-state check")
	}
}

func TestH2WalkerKeepsNoPerCPUScratch(t *testing.T) {
	if strings.Contains(bpfSource(t, "maps.h"), "h2_hdr_scratch") {
		t.Fatal("a per-CPU h2 scratch is shared with whatever task preempts the walker")
	}
	text := bpfSource(t, "h2.c")
	if !strings.Contains(bpfSource(t, "maps.h"), "u32 walk_off;") ||
		!strings.Contains(functionBody(t, text, "h2_frame_step"), "u32 off = fs->walk_off;") {
		t.Fatal("the walk offset must live in the connection's frame state, not in per-CPU memory")
	}
	if strings.Contains(text, "bpf_ringbuf_output(&h2_hdr_events") {
		t.Fatal("h2 records must be written into a ringbuf reservation, not copied from shared scratch")
	}
	if !strings.Contains(functionBody(t, text, "h2_forget_conn"), "h2_emit_close(conn);") {
		t.Fatal("h2_forget_conn must emit its close record without scratch")
	}
}

func TestH2CheapFramesShareTheirHeaderStep(t *testing.T) {
	text := bpfSource(t, "h2.c")
	if !strings.Contains(functionBody(t, text, "h2_frame_step"), "if (h2_payload_consumed_with_header(type, flen, c->avail - off)) {") {
		t.Fatal("a non-header frame whose payload is in the buffer must be consumed in its header step")
	}
	if !strings.Contains(text, "#define H2_MAX_FRAME_STEPS 8192") {
		t.Fatal("the walk budget must cover a full 64 KiB read of minimum-size frames")
	}
}

func TestHTTPPairingRemembersDirection(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	block, ok := mapBlock(maps, "http_reqs")
	if !ok || !strings.Contains(block, "max_entries, 4096") {
		t.Fatal("http_reqs must hold a role entry per live connection")
	}
	for _, field := range []string{"u64 touched_ns;", "u8 inbound;", "u8 answered;"} {
		if !strings.Contains(maps, field) {
			t.Errorf("struct http_req lacks %s", field)
		}
	}
	text := bpfSource(t, "http.c")
	req := functionBody(t, text, "http_request_at")
	hold := strings.Index(req, "if (held && http_req_holds_conn(held, inbound ? 1 : 0, now))")
	replace := strings.Index(req, "bpf_map_update_elem(&http_reqs, &conn, &http_req_zero, BPF_ANY);")
	if hold < 0 || replace < 0 || hold > replace {
		t.Fatal("a pending request must be checked before a new one may replace it")
	}
	resp := functionBody(t, text, "http_response_at")
	if !strings.Contains(resp, "if (!req || !http_response_matches(req->answered, req->inbound, inbound ? 1 : 0))") {
		t.Fatal("a response must travel opposite its request and answer it once")
	}
	if strings.Contains(resp, "bpf_map_delete_elem(&http_reqs") || !strings.Contains(resp, "req->answered = 1;") {
		t.Fatal("an answered request must keep the connection's role instead of being deleted")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "h2.c"), "kprobe_h2_tcp_close"), "bpf_map_delete_elem(&http_reqs, &sk);") {
		t.Fatal("tcp_close must forget the socket's HTTP/1 role")
	}
	for _, f := range []string{"oncpu.c", "oncpu.h"} {
		if !strings.Contains(bpfSource(t, f), "live && !live->answered && live->start_ns ==") {
			t.Errorf("%s treats an answered HTTP/1 request as still open", f)
		}
	}
}

func TestScratchCopiesAreCheckedForOwnership(t *testing.T) {
	cases := []struct{ file, function, slot string }{
		{"http.c", "http_request_at", "SCRATCH_OWNER_HTTP_SCAN"},
		{"http.c", "http_response_at", "SCRATCH_OWNER_HTTP_SCAN"},
		{"http.c", "http_frame_message", "SCRATCH_OWNER_HTTP_SCAN"},
		{"grpcgo.c", "grpc_go_parse", "SCRATCH_OWNER_GRPC_GO"},
		{"grpcgo.c", "uprobe_grpc_go_framer_write_headers", "SCRATCH_OWNER_GRPC_GO"},
		{"nghttp3.c", "nghttp3_collect", "SCRATCH_OWNER_H3_TXN"},
		{"quiche.c", "quiche_collect", "SCRATCH_OWNER_H3_TXN"},
		{"quiche.c", "uprobe_quiche_rs_send_request", "SCRATCH_OWNER_H3_TXN"},
	}
	for _, tc := range cases {
		body := functionBody(t, bpfSource(t, tc.file), tc.function)
		claim := strings.Index(body, "scratch_claim("+tc.slot+");")
		memset := strings.Index(body, "__builtin_memset(")
		if claim < 0 {
			t.Errorf("%s:%s fills shared scratch without claiming it", tc.file, tc.function)
			continue
		}
		if memset >= 0 && memset < claim {
			t.Errorf("%s:%s writes scratch before claiming it", tc.file, tc.function)
		}
	}
	held := map[string][]string{
		"http.c":    {"http_request_at", "http_response_at", "http_frame_message", "http_scan_message"},
		"grpcgo.c":  {"grpc_go_complete", "grpc_go_defer"},
		"nghttp3.c": {"h3_txn_output", "h3_adapter_stash_request"},
		"quiche.c":  {"uprobe_quiche_h3_send_request"},
	}
	for file, fns := range held {
		for _, fn := range fns {
			if !strings.Contains(functionBody(t, bpfSource(t, file), fn), "scratch_held(") {
				t.Errorf("%s:%s copies shared scratch out without checking it still owns it", file, fn)
			}
		}
	}
	maps := bpfSource(t, "maps.h")
	for _, gone := range []string{"grpc_go_pairval_map", "h3_hdr_scratch", "h3_chunk_scratch"} {
		if strings.Contains(maps, gone) {
			t.Errorf("%s is per-CPU scratch that no longer needs to exist", gone)
		}
	}
	if strings.Contains(bpfSource(t, "http3l7.c"), "h3_txn_scratch_map") {
		t.Error("h3_emit_txn must build its record in the ringbuf reservation")
	}
}

func TestMemcachedKeepsOnlyTheOperation(t *testing.T) {
	text := bpfSource(t, "memcached.c")
	if strings.Contains(text, "PT_REGS_PARM3(ctx)") || strings.Contains(text, "mc_key") {
		t.Fatal("memcached probes must not read the key: it carries session and user identifiers")
	}
	if !strings.Contains(functionBody(t, text, "mc_emit"), "mc_op_name(e->details, op);") {
		t.Fatal("memcached details must be the operation name alone")
	}
	if !strings.Contains(functionBody(t, text, "uprobe_memcached_get"), "PT_REGS_PARM6(ctx)") {
		t.Fatal("memcached_get must stash its error out-parameter to tell a miss from a failure")
	}
	if !strings.Contains(functionBody(t, text, "mc_emit"), "s32 error = rc < 0 ? -1 : mc_status_error(op, rc);") {
		t.Fatal("a NULL memcached_get result must be judged by its return code")
	}
}

func TestSQLiteHasNoPoolExhaustionPath(t *testing.T) {
	text := bpfSource(t, "database.c")
	for _, gone := range []string{"sqlite3_step", "EVENT_POOL_EXHAUSTED", "pool_acquire_times"} {
		if strings.Contains(text, gone) {
			t.Errorf("database.c still references %s; sqlite has no pool, so its prepare-to-step gap is a statement's age", gone)
		}
	}
}

func TestQUICInitialCaptureHasACgroupBudget(t *testing.T) {
	block, ok := mapBlock(bpfSource(t, "maps.h"), "quic_cgroup_seen")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_PERCPU_HASH") {
		t.Fatal("the per-cgroup Initial budget must be a per-CPU LRU map")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "http3.c"), "quic_ship"),
		"if (!quic_budget_take(&k) || !quic_cgroup_budget_take(k.cgroup_id, egress))") {
		t.Fatal("a spoofed-source flood must be bounded per cgroup, not only per flow")
	}
}

func TestQPACKEncoderStreamHasAByteBudget(t *testing.T) {
	body := functionBody(t, bpfSource(t, "nghttp3.c"), "h3_capture_stream_bytes")
	if !strings.Contains(body, "if (state & H3_CAPTURED_DROPPED)") {
		t.Fatal("a stream over its budget must stay dropped")
	}
	if !strings.Contains(body, "!h3_encoder_budget_take(&k, want)") ||
		!strings.Contains(body, "(u64)captured + want > H3_CAPTURED_MASK") {
		t.Fatal("the encoder stream must be capped by a per-stream byte budget and before its offset wraps")
	}
	if !strings.Contains(body, "h3_chunk_emit(&k, stream_len, captured, 0, (void *)src, 0);") {
		t.Fatal("dropping the encoder stream must tell userspace with a truncated chunk")
	}
	if strings.Contains(bpfSource(t, "nghttp3.c"), "bpf_ringbuf_output(&h3_stream_chunks") {
		t.Fatal("stream chunks must be written into a ringbuf reservation, not copied from shared scratch")
	}
}

func TestMemcachedMissIsFlaggedForLookupsOnly(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"get of an absent key", "x,1,16", true},
		{"delete of an absent key", "x,3,16", true},
		{"set reporting notfound is a failure, not a miss", "x,2,16", false},
		{"get hit", "x,1,0", false},
		{"unreadable get result", "x,1,-1", false},
	})
	if !strings.Contains(functionBody(t, bpfSource(t, "memcached.c"), "mc_emit"), "e->tcp_state  = result;") {
		t.Fatal("the miss flag must reach the event")
	}
}

func TestResponseSideTrafficReleasesAPendingRequest(t *testing.T) {
	text := bpfSource(t, "http.c")
	spoke := functionBody(t, text, "http_peer_spoke")
	if !strings.Contains(spoke, "http_response_matches(req->answered, req->inbound, inbound)") ||
		!strings.Contains(spoke, "req->answered = 1;") {
		t.Fatal("bytes from the response side must end the exchange the same way a parsed response does")
	}
	resp := functionBody(t, text, "http_response_at")
	if strings.Count(resp, "http_peer_spoke(conn, inbound ? 1 : 0);") != 2 {
		t.Fatal("an unparsed or malformed response must still release the pending request")
	}
	informational := strings.Index(resp, "if (status[0] == '1')")
	if informational < 0 || strings.Contains(resp[informational:informational+60], "http_peer_spoke") {
		t.Fatal("a 1xx interim response must not end the exchange")
	}
	for file, calls := range map[string][]string{
		"http.c":   {"http_peer_spoke(ssl, 0);", "http_peer_spoke(conn, 1);"},
		"gotls.c":  {"http_peer_spoke(conn, 0);", "http_peer_spoke(conn, 1);"},
		"rustls.c": {"http_peer_spoke(conn, dir == H2_DIR_EGRESS ? 0 : 1);"},
	} {
		for _, call := range calls {
			if !strings.Contains(bpfSource(t, file), call) {
				t.Errorf("%s: TLS data that is not HTTP/1 must still release a pending request (%s)", file, call)
			}
		}
	}
}

func TestGoPoolQueuesOnlyAtItsLimitWithNothingIdle(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"at the limit with no idle connection", "q,10,10,0", true},
		{"over the limit after a lowered SetMaxOpenConns", "q,12,10,0", true},
		{"at the limit with an idle connection", "q,10,10,1", false},
		{"below the limit opens a new connection", "q,4,10,0", false},
		{"unlimited pool never queues", "q,500,0,0", false},
	})
}

func TestGoPoolExhaustionIsDetectedAtAcquireAndCountedInEveryMode(t *testing.T) {
	text := bpfSource(t, "goacquire.c")
	entry := functionBody(t, text, "uprobe_go_db_conn")
	if !strings.Contains(entry, "start.exhausted = (u8)go_pool_would_queue(pool.num_open, pool.max_open, pool.idle);") {
		t.Fatal("DB.conn entry must decide from the pool's own counters whether the caller will queue")
	}
	ret := functionBody(t, text, "uprobe_go_db_conn_ret")
	flag := strings.Index(ret, "if (exhausted)")
	minimum := strings.Index(ret, "if (wait < MIN_LATENCY_NS)")
	if flag < 0 || minimum < 0 || flag > minimum {
		t.Fatal("a queued acquisition must be reported even when its wait is under the latency floor")
	}
	emit := functionBody(t, text, "emit_pool_exhausted")
	if !strings.Contains(emit, "e->latency_ns = wait;") || !strings.Contains(emit, "if (agg_absorbed(e, 0))") {
		t.Fatal("the exhaustion event must carry the queue wait and be counted by the kernel table in bypass mode")
	}
	agg := functionBody(t, bpfSource(t, "agg.h"), "agg_from_event")
	if !strings.Contains(agg, "case EVENT_POOL_EXHAUSTED:") {
		t.Fatal("the kernel table must count pool exhaustion, or bypass mode loses it")
	}
}
