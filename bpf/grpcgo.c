// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "protocols.h"


#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
#define GRPC_GO_RECV(ctx)         ((u64)(ctx)->ax)
#define GRPC_GO_HF_PTR(ctx)       ((u64)(ctx)->di)
#define GRPC_GO_HF_LEN(ctx)       ((u64)(ctx)->si)
#define GRPC_GO_WH_STREAM(ctx)    ((u32)(ctx)->bx)
#define GRPC_GO_SRV_FRAME(ctx)    ((u64)(ctx)->di)
#define GRPC_GO_CLI_FRAME(ctx)    ((u64)(ctx)->bx)
#define GRPC_GO_GOROUTINE(ctx)    ((u64)(ctx)->r14)
#define GRPC_GO_SUPPORTED 1
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define GRPC_GO_RECV(ctx)         ((u64)(ctx)->regs[0])
#define GRPC_GO_HF_PTR(ctx)       ((u64)(ctx)->regs[3])
#define GRPC_GO_HF_LEN(ctx)       ((u64)(ctx)->regs[4])
#define GRPC_GO_WH_STREAM(ctx)    ((u32)(ctx)->regs[1])
#define GRPC_GO_SRV_FRAME(ctx)    ((u64)(ctx)->regs[3])
#define GRPC_GO_CLI_FRAME(ctx)    ((u64)(ctx)->regs[1])
#define GRPC_GO_GOROUTINE(ctx)    ((u64)(ctx)->regs[28])
#define GRPC_GO_SUPPORTED 1
#endif


#ifdef GRPC_GO_SUPPORTED

#define GRPC_HF_STRIDE 40
#define GRPC_HF_MAX    32
#define GRPC_NAME_PEEK 12

#define GRPC_METAFRAME_HEADERS_PTR 0
#define GRPC_METAFRAME_FIELDS_PTR 8
#define GRPC_METAFRAME_FIELDS_LEN 16
#define GRPC_FRAMEHEADER_STREAMID 8

struct grpc_hf_ctx {
	u64 fields;
	u32 n;
};

static __noinline int grpc_hf_step(u32 i, struct grpc_hf_ctx *c)
{
	if (i >= c->n)
		return 1;
	u32 zero = 0;
	struct grpc_go_scratch *s = bpf_map_lookup_elem(&grpc_go_scratch_map, &zero);
	if (!s)
		return 1;

	u64 fptr = c->fields + (u64)i * GRPC_HF_STRIDE;
	u64 nptr = 0, nlen = 0;
	if (bpf_probe_read_user(&nptr, sizeof(nptr), (void *)fptr) != 0)
		return 0;
	if (bpf_probe_read_user(&nlen, sizeof(nlen), (void *)(fptr + 8)) != 0)
		return 0;
	if (nlen == 0 || nptr == 0)
		return 0;

	char name[GRPC_NAME_PEEK] = {};
	u32 rn = nlen < GRPC_NAME_PEEK ? (u32)nlen : GRPC_NAME_PEEK;
	if (bpf_probe_read_user(name, rn, (void *)nptr) != 0)
		return 0;

	if (name[0] != ':')
		return 0;

	u64 vptr = 0, vlen = 0;
	if (bpf_probe_read_user(&vptr, sizeof(vptr), (void *)(fptr + 16)) != 0)
		return 0;
	if (bpf_probe_read_user(&vlen, sizeof(vlen), (void *)(fptr + 24)) != 0)
		return 0;
	if (vptr == 0)
		return 0;

	if (name[1] == 'p' && name[2] == 'a' && name[3] == 't' && name[4] == 'h') {
		if (s->have_path)
			return 0;
		__builtin_memset(s->path, 0, sizeof(s->path));
		u32 vl = vlen < (MAX_STRING_LEN - 1) ? (u32)vlen : (MAX_STRING_LEN - 1);
		if (vl > 0 && bpf_probe_read_user(s->path, vl, (void *)vptr) == 0) {
			s->path[vl & (MAX_STRING_LEN - 1)] = '\0';
			s->have_path = 1;
		}
	} else if (name[1] == 'm' && name[2] == 'e' && name[3] == 't') {
		if (s->have_method)
			return 0;
		__builtin_memset(s->method, 0, sizeof(s->method));
		u32 vl = vlen < (sizeof(s->method) - 1) ? (u32)vlen : (sizeof(s->method) - 1);
		if (vl > 0 && bpf_probe_read_user(s->method, vl, (void *)vptr) == 0) {
			s->method[vl & (sizeof(s->method) - 1)] = '\0';
			s->have_method = 1;
		}
	} else if (name[1] == 's' && name[2] == 't' && name[3] == 'a') {
		if (s->have_status)
			return 0;
		__builtin_memset(s->status, 0, sizeof(s->status));
		u32 vl = vlen < (sizeof(s->status) - 1) ? (u32)vlen : (sizeof(s->status) - 1);
		if (vl > 0 && bpf_probe_read_user(s->status, vl, (void *)vptr) == 0) {
			s->status[vl & (sizeof(s->status) - 1)] = '\0';
			s->have_status = 1;
		}
	}
	return 0;
}

#define GRPC_GO_RECV_LOOPY  0
#define GRPC_GO_RECV_SERVER 1
#define GRPC_GO_RECV_CLIENT 2

static __always_inline u64 grpc_go_conn_from_tuple(void)
{
	struct tcp_peer *p = lookup_tcp_peer(PAIR_TCP_SENDMSG);
	if (!p)
		return 0;
	u64 a6[4];
	__builtin_memcpy(&a6[0], p->saddr6, 16);
	__builtin_memcpy(&a6[2], p->daddr6, 16);
	u64 h = mix64(((u64)p->saddr << 32) | p->daddr);
	h = mix64(h ^ (((u64)p->sport << 16) | p->dport));
	h = mix64(h ^ a6[0]);
	h = mix64(h ^ a6[1]);
	h = mix64(h ^ a6[2]);
	h = mix64(h ^ a6[3]);
	return process_scoped_id(h);
}

static __always_inline u64 grpc_go_goroutine(struct pt_regs *ctx)
{
	return process_scoped_id(GRPC_GO_GOROUTINE(ctx));
}

static __always_inline u64 grpc_go_reader_conn(struct pt_regs *ctx)
{
	u64 g = grpc_go_goroutine(ctx);
	u64 *framer = g ? bpf_map_lookup_elem(&grpc_go_reader_framers, &g) : NULL;
	return framer ? *framer : grpc_go_conn_from_tuple();
}

static __always_inline u64 grpc_go_conn(struct pt_regs *ctx, u64 recv, u32 kind)
{
	u64 cookie = bpf_get_attach_cookie(ctx);
	struct grpc_go_field_offsets *o = bpf_map_lookup_elem(&grpc_go_offsets, &cookie);
	if (o && (o->flags & GRPC_GO_TRACK_FRAMER))
		return kind == GRPC_GO_RECV_LOOPY ? 0 : grpc_go_reader_conn(ctx);
	if (!o || !recv)
		return grpc_go_conn_from_tuple();
	u32 off = kind == GRPC_GO_RECV_LOOPY ? o->loopy_framer :
		  kind == GRPC_GO_RECV_SERVER ? o->server_framer : o->client_framer;
	u64 framer = 0;
	if (bpf_probe_read_user(&framer, sizeof(framer), (void *)(recv + off)) != 0 || !framer)
		return grpc_go_conn_from_tuple();
	return process_scoped_id(framer);
}

static __always_inline int grpc_go_tracks_framer(struct pt_regs *ctx)
{
	u64 cookie = bpf_get_attach_cookie(ctx);
	struct grpc_go_field_offsets *o = bpf_map_lookup_elem(&grpc_go_offsets, &cookie);
	return o && (o->flags & GRPC_GO_TRACK_FRAMER);
}

static __always_inline void grpc_go_mark_process(void)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (bpf_map_lookup_elem(&grpc_go_procs, &tgid))
		return;
	u8 one = 1;
	bpf_map_update_elem(&grpc_go_procs, &tgid, &one, BPF_ANY);
}

static __always_inline u64 grpc_go_reader_wire(struct pt_regs *ctx, u64 conn)
{
	u64 g = grpc_go_goroutine(ctx);
	u64 *wire = g ? bpf_map_lookup_elem(&go_reader_conns, &g) : NULL;
	if (!wire)
		return 0;
	u64 w = *wire;
	if (conn) {
		u64 *known = bpf_map_lookup_elem(&grpc_go_wire_conns, &conn);
		if (!known || *known != w)
			bpf_map_update_elem(&grpc_go_wire_conns, &conn, &w, BPF_ANY);
	}
	return w;
}

static __always_inline u64 grpc_go_writer_wire(u64 conn)
{
	u64 *wire = conn ? bpf_map_lookup_elem(&grpc_go_wire_conns, &conn) : NULL;
	if (!wire)
		return 0;
	u64 w = *wire;
	return bpf_map_lookup_elem(&h2_conns, &w) ? w : 0;
}

static __always_inline int grpc_pair_key_build(struct grpc_pair_key *k, u64 conn, u32 stream)
{
	if (!conn)
		return 0;
	__builtin_memset(k, 0, sizeof(*k));
	k->conn = conn;
	k->stream = stream;
	return 1;
}

static const struct grpc_pair_val grpc_pair_val_zero = {};

static __always_inline struct grpc_go_scratch *grpc_go_parse(u64 fields, u64 n, u32 stream)
{
	if (!fields || n == 0)
		return NULL;

	u32 zero = 0;
	struct grpc_go_scratch *s = bpf_map_lookup_elem(&grpc_go_scratch_map, &zero);
	if (!s)
		return NULL;
	scratch_claim(SCRATCH_OWNER_GRPC_GO);
	__builtin_memset(s, 0, sizeof(*s));

	struct grpc_hf_ctx c = {
		.fields = fields,
		.n = n < GRPC_HF_MAX ? (u32)n : GRPC_HF_MAX,
	};
	for (u32 i = 0; i < GRPC_HF_MAX; i++) {
		if (grpc_hf_step(i, &c))
			break;
	}
	s->stream = stream;
	s->start_ns = bpf_ktime_get_ns();
	return s;
}

static __always_inline void grpc_go_complete(void *ctx, struct grpc_go_scratch *s, u8 inbound, u64 conn,
					     u64 wire)
{
	u32 stream = s->stream;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct grpc_pair_key pk;
	int have_key = grpc_pair_key_build(&pk, conn, stream);

	if (s->have_path) {
		u64 start_ns = s->start_ns;
		if (have_key) {
			bpf_map_update_elem(&grpc_go_pairs, &pk, &grpc_pair_val_zero, BPF_ANY);
			struct grpc_pair_val *pv = bpf_map_lookup_elem(&grpc_go_pairs, &pk);
			if (pv) {
				pv->start_ns = start_ns;
				__builtin_memcpy(pv->path, s->path, sizeof(pv->path));
			}
		}
		if (!scratch_held(SCRATCH_OWNER_GRPC_GO)) {
			if (have_key)
				bpf_map_delete_elem(&grpc_go_pairs, &pk);
			return;
		}
		struct event *e = get_event_buf();
		if (e) {
			e->timestamp = start_ns;
			e->pid = pid;
			e->type = EVENT_HTTP_REQ;
			e->latency_ns = 0;
			e->error = 0;
			e->bytes = 0;
			e->tcp_state = HTTP_TRANSPORT_H2_TLS | HTTP_ROLE_KNOWN | (inbound ? HTTP_ROLE_SERVER : 0);
			e->correlation_id = start_ns;
			e->l7_conn = wire;
			e->l7_stream = stream;
			bpf_probe_read_kernel_str(e->target, sizeof(e->target), s->path);
			if (!scratch_held(SCRATCH_OWNER_GRPC_GO))
				return;
			fill_event_peer_pref(e, inbound ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG);
			capture_user_stack(ctx, pid, tid, e);
			emit_event(e);
		}
	} else if (s->have_status) {
		struct event *e = get_event_buf();
		if (e) {
			e->timestamp = bpf_ktime_get_ns();
			e->pid = pid;
			e->type = EVENT_HTTP_RESP;
			e->latency_ns = 0;
			s32 code = http_parse_status3(s->status);
			e->error = code >= 500 ? code : 0;
			e->bytes = 0;
			e->tcp_state = HTTP_TRANSPORT_H2_TLS | HTTP_ROLE_KNOWN | (inbound ? 0 : HTTP_ROLE_SERVER);
			e->l7_conn = wire;
			e->l7_stream = stream;
			bpf_probe_read_kernel_str(e->details, sizeof(e->details), s->status);
			if (!scratch_held(SCRATCH_OWNER_GRPC_GO))
				return;
			if (have_key) {
				struct grpc_pair_val *v = bpf_map_lookup_elem(&grpc_go_pairs, &pk);
				if (v) {
					bpf_probe_read_kernel_str(e->target, sizeof(e->target), v->path);
					e->latency_ns = calc_latency(v->start_ns);
					e->correlation_id = v->start_ns;
					bpf_map_delete_elem(&grpc_go_pairs, &pk);
				}
			}
			fill_event_peer_pref(e, inbound ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG);
			capture_user_stack(ctx, pid, tid, e);
			emit_event(e);
		}
	}
}

static __always_inline void grpc_go_process(void *ctx, u64 fields, u64 n, u32 stream, u8 inbound,
					    u64 conn, u64 wire)
{
	struct grpc_go_scratch *s = grpc_go_parse(fields, n, stream);
	if (s)
		grpc_go_complete(ctx, s, inbound, conn, wire);
}

static __always_inline void grpc_go_defer(struct pt_regs *ctx, u64 fields, u64 n, u32 stream)
{
	u64 g = grpc_go_goroutine(ctx);
	if (!g)
		return;
	struct grpc_go_scratch *s = grpc_go_parse(fields, n, stream);
	if (!s || !(s->have_path || s->have_status) || !scratch_held(SCRATCH_OWNER_GRPC_GO)) {
		bpf_map_delete_elem(&grpc_go_pending_headers, &g);
		return;
	}
	bpf_map_update_elem(&grpc_go_pending_headers, &g, s, BPF_ANY);
}

static __always_inline u32 grpc_go_stream_from_frame(u64 frame)
{
	u64 hf = 0;
	if (bpf_probe_read_user(&hf, sizeof(hf), (void *)(frame + GRPC_METAFRAME_HEADERS_PTR)) != 0 || !hf)
		return 0;
	u32 sid = 0;
	if (bpf_probe_read_user(&sid, sizeof(sid), (void *)(hf + GRPC_FRAMEHEADER_STREAMID)) != 0)
		return 0;
	return sid;
}

static __always_inline void grpc_go_process_frame(struct pt_regs *ctx, u64 frame, u8 inbound, u64 conn)
{
	if (!frame)
		return;
	u64 fptr = 0, flen = 0;
	if (bpf_probe_read_user(&fptr, sizeof(fptr), (void *)(frame + GRPC_METAFRAME_FIELDS_PTR)) != 0)
		return;
	if (bpf_probe_read_user(&flen, sizeof(flen), (void *)(frame + GRPC_METAFRAME_FIELDS_LEN)) != 0)
		return;
	grpc_go_process(ctx, fptr, flen, grpc_go_stream_from_frame(frame), inbound, conn,
			grpc_go_reader_wire(ctx, conn));
}

SEC("uprobe/grpc_go_write_header")
int uprobe_grpc_go_write_header(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	grpc_go_mark_process();
	if (grpc_go_tracks_framer(ctx)) {
		grpc_go_defer(ctx, GRPC_GO_HF_PTR(ctx), GRPC_GO_HF_LEN(ctx), GRPC_GO_WH_STREAM(ctx));
		return 0;
	}
	u64 conn = grpc_go_conn(ctx, GRPC_GO_RECV(ctx), GRPC_GO_RECV_LOOPY);
	grpc_go_process(ctx, GRPC_GO_HF_PTR(ctx), GRPC_GO_HF_LEN(ctx), GRPC_GO_WH_STREAM(ctx), 0, conn,
			grpc_go_writer_wire(conn));
	return 0;
}

SEC("uprobe/grpc_go_server_headers")
int uprobe_grpc_go_server_headers(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	grpc_go_mark_process();
	grpc_go_process_frame(ctx, GRPC_GO_SRV_FRAME(ctx), 1,
			      grpc_go_conn(ctx, GRPC_GO_RECV(ctx), GRPC_GO_RECV_SERVER));
	return 0;
}

SEC("uprobe/grpc_go_client_headers")
int uprobe_grpc_go_client_headers(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	grpc_go_mark_process();
	grpc_go_process_frame(ctx, GRPC_GO_CLI_FRAME(ctx), 1,
			      grpc_go_conn(ctx, GRPC_GO_RECV(ctx), GRPC_GO_RECV_CLIENT));
	return 0;
}

SEC("uprobe/grpc_go_framer_read")
int uprobe_grpc_go_framer_read(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	grpc_go_mark_process();
	u64 g = grpc_go_goroutine(ctx);
	u64 framer = process_scoped_id(GRPC_GO_RECV(ctx));
	if (!g || !framer)
		return 0;
	u64 *known = bpf_map_lookup_elem(&grpc_go_reader_framers, &g);
	if (known && *known == framer)
		return 0;
	bpf_map_update_elem(&grpc_go_reader_framers, &g, &framer, BPF_ANY);
	return 0;
}

SEC("uprobe/grpc_go_framer_write_headers")
int uprobe_grpc_go_framer_write_headers(struct pt_regs *ctx)
{
	u64 g = grpc_go_goroutine(ctx);
	if (!g)
		return 0;
	struct grpc_go_scratch *pending = bpf_map_lookup_elem(&grpc_go_pending_headers, &g);
	if (!pending)
		return 0;
	scratch_claim(SCRATCH_OWNER_GRPC_GO);
	u64 conn = process_scoped_id(GRPC_GO_RECV(ctx));
	grpc_go_complete(ctx, pending, 0, conn, grpc_go_writer_wire(conn));
	bpf_map_delete_elem(&grpc_go_pending_headers, &g);
	return 0;
}

#else

SEC("uprobe/grpc_go_write_header")
int uprobe_grpc_go_write_header(struct pt_regs *ctx) { return 0; }

SEC("uprobe/grpc_go_server_headers")
int uprobe_grpc_go_server_headers(struct pt_regs *ctx) { return 0; }

SEC("uprobe/grpc_go_client_headers")
int uprobe_grpc_go_client_headers(struct pt_regs *ctx) { return 0; }

SEC("uprobe/grpc_go_framer_read")
int uprobe_grpc_go_framer_read(struct pt_regs *ctx) { return 0; }

SEC("uprobe/grpc_go_framer_write_headers")
int uprobe_grpc_go_framer_write_headers(struct pt_regs *ctx) { return 0; }

#endif
