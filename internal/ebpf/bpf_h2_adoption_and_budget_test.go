package ebpf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestH2ConnectionIsAdoptedOnlyFromPrefaceOrOwnWrites(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"ingress preface", "a,1,0,0,0", true},
		{"egress preface", "a,1,1,0,0", true},
		{"preface inside an HTTP/1 exchange", "a,1,0,0,1", false},
		{"egress preface inside an HTTP/1 exchange", "a,1,1,0,1", false},
		{"frame-shaped ingress buffer", "a,0,0,1,0", false},
		{"frame-shaped ingress body after an HTTP/1 request", "a,0,0,1,1", false},
		{"frame-shaped egress buffer on a late-joined connection", "a,0,1,1,0", true},
		{"frame-shaped egress body of an HTTP/1 exchange", "a,0,1,1,1", false},
		{"egress buffer that is not a frame", "a,0,1,0,0", false},
	})
}

func TestH2PrefacePinsWhichSideCarriesRequests(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"no preface seen, ingress", "d,1,0,0", true},
		{"no preface seen, egress", "d,1,1,0", true},
		{"peer sent the preface, ingress carries requests", "d,2,0,1", true},
		{"peer sent the preface, egress carries responses", "d,2,1,2", true},
		{"process sent the preface, egress carries requests", "d,3,1,1", true},
		{"process sent the preface, ingress carries responses", "d,3,0,2", true},
		{"peer sent the preface, ingress is not a response side", "d,2,0,2", false},
		{"unanswered preface, ingress carries requests", "d,4,0,1", true},
		{"unanswered preface, egress carries responses", "d,4,1,2", true},
		{"refused preface pins nothing", "d,5,0,0", true},
		{"upgraded connection pins nothing before its preface", "d,6,1,0", true},
	})
}

func TestH2IngressPrefaceIsTrustedOnlyWithTheServersOwnFrames(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"first thing on the connection", "f,0,0,0,4", true},
		{"after the server already wrote frames", "f,1,0,0,2", true},
		{"again after the server refused it", "f,5,0,0,4", true},
		{"after a 101 upgrade", "f,6,0,0,4", true},
		{"repeated before the server answered", "f,4,0,0,4", true},
		{"the server's writes cannot be seen", "f,0,0,1,2", true},
		{"the process sends the preface itself", "f,0,1,0,3", true},
	})
}

func TestH2RefusedAndUpgradedConnectionsWaitForAPreface(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"seen", "w,1", false},
		{"peer client", "w,2", false},
		{"self client", "w,3", false},
		{"unconfirmed", "w,4", false},
		{"refused", "w,5", true},
		{"upgraded", "w,6", true},
	})
}

func TestH2PushPromiseBlocksAreWalkedPastTheirPromisedStream(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"push promise is not skipped with its header", "s,5,10,100", false},
		{"promised stream id", "k,5,4,4", true},
		{"headers with priority", "k,1,36,5", true},
		{"headers without priority", "k,1,4,0", true},
		{"priority flag bit on a continuation", "k,9,36,0", true},
	})
}

func TestAnHTTP1AnswerRefusesAnUnconfirmedPreface(t *testing.T) {
	http := bpfSource(t, "http.c")
	refuse := functionBody(t, http, "h2_refuse_unconfirmed")
	if !strings.Contains(refuse, "if (state && *state == H2_CONN_UNCONFIRMED)\n\t\t*state = H2_CONN_REFUSED;") {
		t.Error("only a connection still waiting for its server may be refused")
	}
	response := functionBody(t, http, "http_response_at")
	upgrade := strings.Index(response, "u8 upgraded = H2_CONN_UPGRADED;")
	refused := strings.Index(response, "if (!inbound)\n\t\th2_refuse_unconfirmed(conn);")
	pair := strings.Index(response, "bpf_map_lookup_elem(&http_reqs, &conn);\n\tif (!req ||")
	if upgrade < 0 || refused < upgrade || pair < refused {
		t.Error("a 101 must let the preface through, and a final answer must refuse it even when no request was paired")
	}
}

func TestH2HeaderBlockBudget(t *testing.T) {
	runL7Rules(t, []l7RuleCase{
		{"empty block", "b,0,1024", true},
		{"block reaching the userspace assembly cap", "b,64512,1024", true},
		{"block past the userspace assembly cap", "b,64513,1024", false},
		{"cgroup within its fair share", "c,1048576,1048576,2000000,1048576", true},
		{"cgroup over its share while the ring drains", "c,9000000,1048576,4096,1048576", true},
		{"cgroup over its share under ring pressure", "c,9000000,1048576,1048576,1048576", false},
	})
}

func TestH2HeaderBlockCapMatchesUserspaceAssembly(t *testing.T) {
	frame := bpfSource(t, "h2_frame.h")
	if !strings.Contains(frame, "#define H2_HDR_BLOCK_MAX (64 * 1024)") {
		t.Fatal("H2_HDR_BLOCK_MAX must stay 64 KiB")
	}
	decoder, err := os.ReadFile(filepath.Join("h2decode", "decode.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`defaultMaxAssembly\s+= 64 \* 1024`).Match(decoder) {
		t.Fatal("the kernel stops a header block where userspace would discard it; both caps must stay equal")
	}
}

func TestH2RecordFlagsMatchTheDecoder(t *testing.T) {
	events := bpfSource(t, "events.h")
	decoder, err := os.ReadFile(filepath.Join("h2decode", "decode.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"#define H2_HDR_FLAG_SKIPPED      0x10", "flagSkipped      = 0x10"},
		{"#define H2_HDR_FLAG_REQUEST_SIDE 0x20", "flagRequestSide  = 0x20"},
		{"#define H2_HDR_FLAG_RESPONSE_SIDE 0x40", "flagResponseSide = 0x40"},
		{"#define H2_HDR_FLAG_UNCONFIRMED  0x80", "flagUnconfirmed  = 0x80"},
		{"#define H2_HDR_KIND_PUSH_PROMISE 1", "kindPushPromise uint8 = 1"},
		{"#define H2_HDR_KIND_CONFIRM      2", "kindConfirm     uint8 = 2"},
	} {
		if !strings.Contains(events, pair[0]) || !strings.Contains(string(decoder), pair[1]) {
			t.Errorf("record flag out of step between events.h and h2decode: %q / %q", pair[0], pair[1])
		}
	}
}

func TestH2WalkAdoptsUnknownConnectionsThroughTheRule(t *testing.T) {
	body := functionBody(t, bpfSource(t, "h2.c"), "h2_walk_prepare")
	for _, want := range []string{
		"h2_adopt_allowed(pfx != 0, dir == H2_DIR_EGRESS,",
		"!pfx && h2_start_looks_h2(base, avail),",
		"h2_carries_http1(conn, H2_WALK_TRANSPORT(dirtx))",
		"conn_state = h2_prefaced_state(prior, dir == H2_DIR_EGRESS, dirtx & H2_WALK_EGRESS_UNSEEN);",
		"h2_emit_control(conn, bpf_get_current_cgroup_id(), 0, H2_HDR_KIND_CONFIRM)",
		"if (conn_state == H2_CONN_UNCONFIRMED)\n\t\tfs->role |= H2_HDR_FLAG_UNCONFIRMED;",
		"int side = h2_conn_side(conn_state, dir == H2_DIR_EGRESS);",
		"fs->peer_sk = peer_sk;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("h2_walk_prepare lacks %q", want)
		}
	}
	adopt := strings.Index(body, "h2_adopt_allowed(")
	known := strings.Index(body, "if (!known || (pfx && conn_state != H2_CONN_UPGRADED)) {")
	if adopt < 0 || known < 0 || adopt < known {
		t.Error("an unknown connection, and any preface outside an upgrade, goes through the adoption rule")
	}
}

func TestH2FragmentsCarryThePinnedSide(t *testing.T) {
	cb := functionBody(t, bpfSource(t, "h2.c"), "h2_frame_step")
	if !strings.Contains(cb, "(fs->sliced ? H2_HDR_FLAG_MID_FRAME : 0) | fs->role;") {
		t.Fatal("every header fragment must carry the side the preface pinned for its direction")
	}
	if !strings.Contains(bpfSource(t, "maps.h"), "u8  role;") {
		t.Fatal("struct h2_frame_state lacks the pinned role")
	}
}

func TestH2HeaderFragmentsPassTheBudgetBeforeTheRing(t *testing.T) {
	text := bpfSource(t, "h2.c")
	cb := functionBody(t, text, "h2_frame_step")
	admit := strings.Index(cb, "if (!fs->skip_block && !h2_hdr_admit(fs, c->cgroup_id, frag))")
	emit := strings.Index(cb, "h2_emit_fragment(c, fs, seq,")
	marker := strings.Index(cb, "h2_emit_skipped(c, fs->stream_id, flags);")
	if admit < 0 || emit < 0 || marker < 0 || admit > emit {
		t.Fatal("a header fragment must pass the block and cgroup budget before it reaches the ring, and a skipped block must end with a marker")
	}
	reset := functionBody(t, text, "h2_frame_step")
	if !strings.Contains(reset, "if (fs->skip_block)\n\t\t\th2_emit_skipped(c, fs->stream_id, fs->role);") ||
		!strings.Contains(reset, "fs->block_bytes = 0;") {
		t.Fatal("a new HEADERS frame must close a skipped block and start a fresh block budget")
	}
	admitBody := functionBody(t, text, "h2_hdr_admit")
	for _, want := range []string{
		"h2_block_fits(fs->block_bytes, frag)",
		"bpf_ringbuf_query(&h2_hdr_events, BPF_RB_AVAIL_DATA)",
		"H2_HDR_CGROUP_FAIR_BYTES",
		"H2_HDR_RING_PRESSURE_BYTES",
	} {
		if !strings.Contains(admitBody, want) {
			t.Errorf("h2_hdr_admit lacks %q", want)
		}
	}
	skipped := functionBody(t, text, "h2_emit_skipped")
	seq := strings.Index(skipped, "u32 seq = h2_next_seq(c->conn_id, c->dir);")
	reserve := strings.Index(skipped, "bpf_ringbuf_reserve(&h2_hdr_events")
	if seq < 0 || reserve < 0 || seq > reserve {
		t.Fatal("the skip marker must take its seq before reserving, so a lost marker still leaves a gap userspace resets on")
	}
	if !strings.Contains(skipped, "H2_HDR_FLAG_SKIPPED | H2_HDR_FLAG_END_HEADERS") {
		t.Fatal("the skip marker must end the block it replaces")
	}
}

func TestH2HeaderBudgetMapIsPerCgroupLRU(t *testing.T) {
	block, ok := mapBlock(bpfSource(t, "maps.h"), "h2_hdr_budgets")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") || !strings.Contains(block, "__type(key, u64);") {
		t.Fatal("h2_hdr_budgets must be an LRU map keyed by cgroup id")
	}
}

func TestH2WalkBudgetCoversA64KiBReadOfTinyFrames(t *testing.T) {
	re := regexp.MustCompile(`#define H2_MAX_FRAME_STEPS (\d+)`)
	m := re.FindStringSubmatch(bpfSource(t, "h2.c"))
	if m == nil {
		t.Fatal("H2_MAX_FRAME_STEPS not found")
	}
	steps := 0
	for _, c := range m[1] {
		steps = steps*10 + int(c-'0')
	}
	if steps*9 < 64*1024 {
		t.Fatalf("H2_MAX_FRAME_STEPS=%d walks only %d bytes of 9-byte frames; a 64 KiB read desyncs", steps, steps*9)
	}
}

func TestPlaintextH2WalksNameTheirOwnSocketAsPeer(t *testing.T) {
	text := bpfSource(t, "h2.c")
	if !strings.Contains(functionBody(t, text, "h2_emit_segment"), "h2_emit_frames(base, len, conn, dir, transport, conn);") ||
		!strings.Contains(functionBody(t, text, "h2_emit_message"), "h2_emit_frames((void *)info->base, moved, conn, dir, transport, conn);") {
		t.Fatal("a plaintext h2 walk knows its socket and must take the peer from it")
	}
	if !strings.Contains(text, "fill_h2_record_peer_sk(r, fs->peer_sk);") {
		t.Fatal("h2 fragments must take their peer from the connection's socket")
	}
}
