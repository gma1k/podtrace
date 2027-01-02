package ebpf

import (
	"strings"
	"testing"
)

func TestHTTPEventsTakeTheirPeerFromTheirOwnSocket(t *testing.T) {
	text := bpfSource(t, "http.c")
	for _, fn := range []string{"http_request_at", "http_response_at"} {
		body := functionBody(t, text, fn)
		if !strings.Contains(body, "fill_event_peer_sk(e, peer_sk);") {
			t.Errorf("%s must fill the peer from the socket its caller names", fn)
		}
		if strings.Contains(body, "fill_event_peer(e)") || strings.Contains(body, "fill_event_peer_pref(") {
			t.Errorf("%s still takes the peer from the thread's last TCP call", fn)
		}
	}
	if !strings.Contains(functionBody(t, text, "kprobe_http_tcp_sendmsg"), "HTTP_TRANSPORT_PLAINTEXT, sk, seq_known, seq, sk)") {
		t.Error("the plaintext send path must name its own socket as the peer")
	}
	if !strings.Contains(functionBody(t, text, "http_tcp_recvmsg_return"), "seq_valid, copied_seq, sk)") {
		t.Error("the plaintext receive path must name its own socket as the peer")
	}
}

func TestPeerIsReadFromTheSocketTuple(t *testing.T) {
	helpers := bpfSource(t, "helpers.h")
	idx := strings.Index(helpers, "#define SET_PEER_FROM_SK(dst, skaddr)")
	if idx < 0 {
		t.Fatal("SET_PEER_FROM_SK not found")
	}
	macro := helpers[idx : strings.Index(helpers[idx:], "} while (0)")+idx]
	for _, want := range []string{
		"__sk_common.skc_dport",
		"__sk_common.skc_family",
		"__sk_common.skc_num",
		"__sk_common.skc_daddr",
		"__sk_common.skc_rcv_saddr",
		"__sk_common.skc_v6_daddr.in6_u.u6_addr8",
		"__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8",
		"(dst)->peer_dport = __builtin_bswap16(__dport);",
	} {
		if !strings.Contains(macro, want) {
			t.Errorf("SET_PEER_FROM_SK lacks %q", want)
		}
	}
	if !strings.Contains(macro, "if (!__dport || (__family != AF_INET && __family != AF_INET6))") {
		t.Error("a listening or non-inet socket has no peer and must leave it empty")
	}
}

func TestTLSPeerTrustsOnlyAStashTakenInsideTheCall(t *testing.T) {
	body := functionBody(t, bpfSource(t, "helpers.h"), "tls_peer_sk")
	for _, want := range []string{
		"u32 pair = inbound ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG;",
		"p && p->sk && since_ns && p->stash_ns >= since_ns",
		"bpf_map_update_elem(&tls_conn_sk, &conn, &sk, BPF_ANY);",
		"bpf_map_lookup_elem(&tls_conn_sk, &conn);",
		"if (sk_is_ours(sk))\n\t\t\t\treturn sk;\n\t\t\tbpf_map_delete_elem(&tls_conn_sk, &conn);",
		"return sk_is_ours(guess) ? guess : 0;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("tls_peer_sk lacks %q", want)
		}
	}
	exact := strings.Index(body, "p->stash_ns >= since_ns")
	bound := strings.Index(body, "bpf_map_lookup_elem(&tls_conn_sk, &conn);")
	guess := strings.Index(body, "lookup_tcp_peer(pair)")
	if exact < 0 || bound < 0 || guess < 0 || exact > bound || bound > guess {
		t.Error("tls_peer_sk must prefer the call's own socket, then the bound socket, and guess from the thread only last")
	}
}

func TestARememberedSocketNamesAPeerOnlyInItsOwnCgroup(t *testing.T) {
	ours := functionBody(t, bpfSource(t, "helpers.h"), "sk_is_ours")
	for _, want := range []string{
		"if (o && o->cgroup_id == mine)\n\t\treturn 1;",
		"return sk_cgroup_id(skaddr) == mine;",
	} {
		if !strings.Contains(ours, want) {
			t.Errorf("sk_is_ours lacks %q; a freed struct sock can come back as another pod's socket", want)
		}
	}
	dispatch := functionBody(t, bpfSource(t, "rustls.c"), "rustls_dispatch")
	if !strings.Contains(dispatch, "u64 peer = sk_is_ours(sk) ? sk : 0;") || strings.Count(dispatch, ", peer);") != 3 {
		t.Error("rustls events must name a peer only from a socket of their own cgroup")
	}
}

func TestTLSCallsRecordWhenTheyStarted(t *testing.T) {
	text := bpfSource(t, "http.c")
	for _, fn := range []string{"ssl_write_stash", "ssl_read_stash", "uprobe_gnutls_record_recv"} {
		if !strings.Contains(functionBody(t, text, fn), ".entry_ns = bpf_ktime_get_ns(),") {
			t.Errorf("%s must record when the call started so only sockets touched inside it name the peer", fn)
		}
	}
	for fn, want := range map[string]string{
		"ssl_write_dispatch":           "u64 peer = tls_peer_sk(ssl, 0, since);",
		"ssl_read_complete":            "u64 peer = tls_peer_sk(conn, 1, since);",
		"uretprobe_gnutls_record_send": "u64 peer = tls_peer_sk(session, 0, since);",
		"uretprobe_gnutls_record_recv": "u64 peer = tls_peer_sk(conn, 1, since);",
	} {
		if !strings.Contains(functionBody(t, text, fn), want) {
			t.Errorf("%s lacks %q", fn, want)
		}
	}
	gotls := bpfSource(t, "gotls.c")
	if !strings.Contains(functionBody(t, gotls, "uprobe_go_tls_read"), ".entry_ns = bpf_ktime_get_ns(),") ||
		!strings.Contains(functionBody(t, gotls, "uprobe_go_tls_read_ret"), "u64 peer = tls_peer_sk(conn, 1, since);") {
		t.Error("Go TLS reads must take the peer from the socket read inside the call")
	}
	if !strings.Contains(functionBody(t, gotls, "uprobe_go_tls_write"), "u64 peer = tls_peer_sk(conn, 0, 0);") {
		t.Error("Go TLS writes run before their send and must take the connection's bound socket")
	}
}

func TestTLSHandshakesBindTheirConnectionToTheirSocket(t *testing.T) {
	bind := functionBody(t, bpfSource(t, "helpers.h"), "tls_bind_handshake_sk")
	for _, want := range []string{
		"make_pair_key(PAIR_TCP_RECVMSG)",
		"k.pair = PAIR_TCP_SENDMSG;",
		"p->stash_ns >= at",
		"bpf_map_update_elem(&tls_conn_sk, &conn, &sk, BPF_ANY);",
	} {
		if !strings.Contains(bind, want) {
			t.Errorf("tls_bind_handshake_sk lacks %q", want)
		}
	}
	gohs := bpfSource(t, "gohandshake.c")
	if !strings.Contains(functionBody(t, gohs, "uprobe_go_tls_handshake"), ".conn = process_scoped_id(GO_HS_RECV(ctx)),") {
		t.Error("the Go handshake entry must record its *tls.Conn: the return sites no longer hold the receiver")
	}
	if !strings.Contains(functionBody(t, gohs, "uprobe_go_tls_handshake_ret"), "if (!error_type)\n\t\ttls_bind_handshake_sk(conn, began);") {
		t.Error("a successful Go handshake must bind its connection to the socket it used")
	}
	network := bpfSource(t, "network.c")
	if !strings.Contains(functionBody(t, network, "ssl_handshake_return"), "if (ret == 1)\n\t\ttls_bind_handshake_sk(process_scoped_id(ssl), began);") {
		t.Error("a completed OpenSSL handshake must bind its SSL to the socket it used")
	}
	if !strings.Contains(functionBody(t, network, "tls_session_handshake_entry"), "bpf_map_update_elem(&tls_hs_session, &id, &session, BPF_ANY);") {
		t.Error("the GnuTLS handshake entry must record its session")
	}
	gnutlsRet := functionBody(t, network, "tls_session_handshake_return")
	if !strings.Contains(gnutlsRet, "bpf_map_delete_elem(&tls_hs_session, &id);") ||
		!strings.Contains(gnutlsRet, "if (ret == 0 && binds_socket)\n\t\ttls_bind_handshake_sk(process_scoped_id(session), began);") {
		t.Error("a completed GnuTLS handshake must bind its session to the socket it used and drop the record")
	}
	block, ok := mapBlock(bpfSource(t, "maps.h"), "tls_hs_session")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
		t.Error("tls_hs_session must be an LRU map")
	}
}

func TestTLSConnectionSocketMapIsLRU(t *testing.T) {
	block, ok := mapBlock(bpfSource(t, "maps.h"), "tls_conn_sk")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
		t.Fatal("tls_conn_sk must be an LRU map")
	}
}

func TestRustlsReadsBindTheirPlaintextBufferToTheFeedingSocket(t *testing.T) {
	text := bpfSource(t, "rustls.c")
	read := functionBody(t, text, "rustls_read_sk")
	for _, want := range []string{
		"make_pair_key(PAIR_TCP_RECVMSG)",
		"(!last || p->stash_ns > *last)",
		"bpf_map_update_elem(&rustls_plain_conn, &plain, &sk, BPF_ANY);",
		"bpf_map_lookup_elem(&rustls_plain_conn, &plain);",
	} {
		if !strings.Contains(read, want) {
			t.Errorf("rustls_read_sk lacks %q", want)
		}
	}
	if strings.Contains(read, "PAIR_TCP_SENDMSG") || strings.Contains(read, "lookup_tcp_peer(") {
		t.Error("a rustls read must never take its connection from the thread's last send")
	}
	key := functionBody(t, text, "rustls_plain_key")
	for _, want := range []string{"RUSTLS_USER_PTR_MIN", "RUSTLS_USER_PTR_MAX", "(plain & 7)", "process_scoped_id(plain)"} {
		if !strings.Contains(key, want) {
			t.Errorf("rustls_plain_key lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, text, "uprobe_rustls_read"), "rustls_read_sk(key, rustls_plain_key(RUSTLS_SELF(ctx)))") {
		t.Error("uprobe_rustls_read must resolve its socket through the reader's plaintext buffer")
	}
	ret := functionBody(t, text, "uretprobe_rustls_read")
	stamp := strings.Index(ret, "bpf_map_update_elem(&rustls_last_read, &key, &now, BPF_ANY);")
	ok := strings.Index(ret, "if (!RUSTLS_RET_OK(ctx))")
	if stamp < 0 || ok < 0 || stamp > ok {
		t.Error("every rustls read, also one that returned WouldBlock, must stamp the thread so later recvs are told apart")
	}
	if !strings.Contains(text, "#define RUSTLS_PEEK 8") {
		t.Error("the rustls peek must stay 8 bytes; uprobe_rustls_write sits on the deepest pre-6.13 stack path")
	}
}

func TestGRPCGoEventsTakeTheStashOfTheirDirection(t *testing.T) {
	body := functionBody(t, bpfSource(t, "grpcgo.c"), "grpc_go_complete")
	if strings.Count(body, "fill_event_peer_pref(e, inbound ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG);") != 2 {
		t.Fatal("grpc-go request and response events must take the stash of the direction they travelled")
	}
}

func TestTCPCloseForgetsProcessScopedHTTPState(t *testing.T) {
	body := functionBody(t, bpfSource(t, "h2.c"), "kprobe_h2_tcp_close")
	for _, want := range []string{
		"bpf_map_delete_elem(&http_pipelines, &sk);",
		"bpf_map_delete_elem(&http_reqs, &scoped);",
		"bpf_map_delete_elem(&http_pipelines, &scoped);",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("kprobe_h2_tcp_close lacks %q; rustls keys HTTP/1 state by the process-scoped socket", want)
		}
	}
}

func TestGoTLSAndGnuTLSForgetTheirConnectionOnClose(t *testing.T) {
	gotls := bpfSource(t, "gotls.c")
	if strings.Count(gotls, "SEC(\"uprobe/go_tls_close\")") != 2 {
		t.Fatal("uprobe_go_tls_close must exist for supported and stub architectures")
	}
	if !strings.Contains(functionBody(t, gotls, "uprobe_go_tls_close"), "tls_forget_conn(process_scoped_id(GO_ARG_RECV(ctx)));") {
		t.Fatal("crypto/tls.(*Conn).Close must forget the state kept under the *tls.Conn")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "http.c"), "uprobe_gnutls_deinit"), "tls_forget_l7((u64)PT_REGS_PARM1(ctx));") {
		t.Fatal("gnutls_deinit must forget the state kept under the session")
	}
}

func TestH3ClientResponseHeadersNeverOverwriteTheRequest(t *testing.T) {
	text := bpfSource(t, "http3l7.c")
	field := functionBody(t, text, "h3_capture_field")
	if !strings.Contains(field, "if (!response)\n\t\th3_capture_tp(") {
		t.Fatal("a response's traceparent must never replace the request's")
	}
	if !strings.Contains(functionBody(t, text, "h3_capture_hdr"), "if (response && p->vlen[slot])\n\t\t\treturn;") {
		t.Fatal("a response header must only fill a slot the request left empty")
	}
	if !strings.Contains(functionBody(t, text, "h3_capture_hdr"), "(u8)vn | (response ? H3_HDR_FROM_RESPONSE : 0);") {
		t.Fatal("a header the response carried must be marked, or it reads as the request's")
	}
	if !strings.Contains(functionBody(t, text, "uprobe_h3_parse_headers_ret"), ".response = key != 0,") {
		t.Fatal("parseHeaders on a client in-flight key decodes a response")
	}
	if !strings.Contains(functionBody(t, text, "uprobe_h3_qpack_write_field"), "GO_REG3(ctx), GO_REG4(ctx), 0);") {
		t.Fatal("the client's own request fields must still be captured")
	}
}
