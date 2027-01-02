// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "protocols.h"
#include "oncpu.h"

#define HTTP_METHOD_UNKNOWN 0
#define HTTP_METHOD_GET     1
#define HTTP_METHOD_PUT     2
#define HTTP_METHOD_POST    3
#define HTTP_METHOD_HEAD    4
#define HTTP_METHOD_PATCH   5
#define HTTP_METHOD_DELETE  6
#define HTTP_METHOD_OPTIONS 7

#define HTTP_INBOUND 0x80
#define HTTP_SEQ_KNOWN 0x40
#define HTTP_IN_BUFFER 0x20
#define HTTP_DIRECTION_FLAGS (HTTP_INBOUND | HTTP_SEQ_KNOWN | HTTP_IN_BUFFER)

static __always_inline int http_method_probe(const u8 *b)
{
	if (b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ')
		return (HTTP_METHOD_GET << 8) | 3;
	if (b[0] == 'P' && b[1] == 'U' && b[2] == 'T' && b[3] == ' ')
		return (HTTP_METHOD_PUT << 8) | 3;
	if (b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ')
		return (HTTP_METHOD_POST << 8) | 4;
	if (b[0] == 'H' && b[1] == 'E' && b[2] == 'A' && b[3] == 'D' && b[4] == ' ')
		return (HTTP_METHOD_HEAD << 8) | 4;
	if (b[0] == 'P' && b[1] == 'A' && b[2] == 'T' && b[3] == 'C' && b[4] == 'H' &&
	    b[5] == ' ')
		return (HTTP_METHOD_PATCH << 8) | 5;
	if (b[0] == 'D' && b[1] == 'E' && b[2] == 'L' && b[3] == 'E' && b[4] == 'T' &&
	    b[5] == 'E' && b[6] == ' ')
		return (HTTP_METHOD_DELETE << 8) | 6;
	if (b[0] == 'O' && b[1] == 'P' && b[2] == 'T' && b[3] == 'I' && b[4] == 'O' &&
	    b[5] == 'N' && b[6] == 'S' && b[7] == ' ')
		return (HTTP_METHOD_OPTIONS << 8) | 7;
	return 0;
}

static __always_inline int http_method_code(const u8 *b)
{
	return http_method_probe(b) >> 8;
}

static __always_inline int http_method_len(const u8 *b)
{
	return http_method_probe(b) & 0xff;
}


static __always_inline int http_should_trace(void)
{
	u32 zero = 0;
	u32 *enabled = bpf_map_lookup_elem(&cgroup_filter_enabled, &zero);
	if (enabled && *enabled) {
		u64 cgid = bpf_get_current_cgroup_id();
		if (!cgroup_targeted(cgid))
			return 0;
	}
	return 1;
}

__noinline int http_scan_step(u32 i, u32 rlen, u32 want_tp)
{
	if (i >= rlen || i >= HTTP_SCAN_BUF_SIZE)
		return 1;
	u32 zero = 0;
	char *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (!buf || !st)
		return 1;
	if (want_tp && st->tp_pos < 0 && i + 16 < HTTP_SCAN_BUF_SIZE && i + 12 <= rlen) {
		const char needle[] = "traceparent:";
		u32 diff = 0;
		u32 j;
#pragma unroll
		for (j = 0; j < 12; j++) {
			u32 at = i + j;
			barrier_var(at);
			diff |= (u32)(((u8)buf[at & (HTTP_SCAN_BUF_SIZE - 1)] | 0x20) ^ (u8)needle[j]);
		}
		if (diff == 0)
			st->tp_pos = (s32)i;
	}
	u32 idx = i;
	barrier_var(idx);
	return h1_scan_byte(&st->frame, (u8)buf[idx & (HTTP_SCAN_BUF_SIZE - 1)], i);
}

static const struct h1_scan h1_scan_zero = {};

#define HTTP_FRAME_HEAD    1
#define HTTP_FRAME_WANT_TP 2

__noinline u64 http_frame_message(u64 base, u64 avail, u32 status, u32 flags)
{
	u32 zero = 0;
	char *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (!buf || !st)
		return 0;
	st->tp_pos = -1;
	if (!base || !avail)
		return 0;
	scratch_claim(SCRATCH_OWNER_HTTP_SCAN);
	u32 rlen = (avail < HTTP_SCAN_BUF_SIZE) ? (u32)avail : HTTP_SCAN_BUF_SIZE;
	if (bpf_probe_read_user(buf, rlen, (void *)base) != 0)
		return 0;
	st->frame = h1_scan_zero;

	for (u32 i = 0; i < HTTP_SCAN_BUF_SIZE; i++) {
		if (http_scan_step(i, rlen, flags & HTTP_FRAME_WANT_TP))
			break;
	}
	s32 tp = st->tp_pos;
	st->tp_pos = -1;
	u32 hdr_end = st->frame.hdr_end;
	u64 len = h1_message_len(&st->frame, status != 0, status, (flags & HTTP_FRAME_HEAD) ? 1 : 0);
	if (!scratch_held(SCRATCH_OWNER_HTTP_SCAN))
		return 0;
	if (tp < 0 || (hdr_end && (u32)tp >= hdr_end))
		return len;

	u32 v = (u32)tp + 12;
	if (v < rlen) {
		u32 idx = v;
		barrier_var(idx);
		if (buf[idx & (HTTP_SCAN_BUF_SIZE - 1)] == ' ')
			v++;
	}
	if (v + W3C_TRACEPARENT_LEN <= rlen)
		st->tp_pos = (s32)v;
	return len;
}

static __always_inline u64 http_scan_message(void *base, u64 avail, char *out, u32 status, u8 head)
{
	if (out)
		out[0] = '\0';
	u64 len = http_frame_message((u64)base, avail, status,
				     (head ? HTTP_FRAME_HEAD : 0) | (out ? HTTP_FRAME_WANT_TP : 0));
	if (!out)
		return len;
	u32 zero = 0;
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (!st || st->tp_pos < 0 || !scratch_held(SCRATCH_OWNER_HTTP_SCAN))
		return len;
	u32 v = (u32)st->tp_pos & (HTTP_SCAN_BUF_SIZE - 1);
	__builtin_memcpy(out, "traceparent: ", 13);
	if (bpf_probe_read_user(out + 13, W3C_TRACEPARENT_LEN, (char *)base + v) != 0) {
		out[0] = '\0';
		return len;
	}
	out[13 + W3C_TRACEPARENT_LEN] = '\0';
	return len;
}

static const struct http_req http_req_zero = {};
static const struct http_pipeline http_pipeline_zero = {};

static __always_inline int http_req_holds_conn(const struct http_req *r, u8 inbound, u64 now)
{
	return http_req_holds_conn_state(r->inbound, r->answered, r->touched_ns, inbound, now);
}

static __always_inline void http_peer_spoke(u64 conn, u8 inbound)
{
	struct http_req *req = bpf_map_lookup_elem(&http_reqs, &conn);
	if (req && !req->promoted && http_response_matches(req->answered, req->inbound, inbound)) {
		req->answered = 1;
		req->touched_ns = bpf_ktime_get_ns();
	}
}

static __always_inline void http_count_pipeline_drops(u32 reason, u64 count)
{
	u64 *n = bpf_map_lookup_elem(&http_pipeline_drops, &reason);
	if (n && count)
		*n += count;
}

static __always_inline void http_count_pipeline_drop(u32 reason)
{
	http_count_pipeline_drops(reason, 1);
}

static __always_inline u64 http_pack_span(u64 avail, u32 seq)
{
	if (avail > 0xffffffffULL)
		avail = 0xffffffffULL;
	return ((u64)seq << 32) | avail;
}

static __always_inline void http_set_request_boundary(struct http_req *r, u8 seq_known, u32 seq, u64 len)
{
	r->req_boundary_known = seq_known && len;
	r->req_boundary_seq = seq + (u32)len;
}

static __always_inline void http_abandon_pipeline(struct http_req *req, u64 conn, u64 lost)
{
	http_count_pipeline_drops(HTTP_PIPELINE_DROP_UNFRAMED, lost + req->queued);
	if (req->queued)
		bpf_map_delete_elem(&http_pipelines, &conn);
	req->queued = 0;
	req->promoted = 0;
	req->answered = 1;
	req->resp_boundary_known = 0;
	req->touched_ns = bpf_ktime_get_ns();
}

static __always_inline char *http_enqueue(struct http_req *held, u64 conn, u64 now, u8 method,
					  const char *buf, u32 p)
{
	u8 queued = held->queued;
	if (queued >= H1_PIPELINE_DEPTH) {
		http_count_pipeline_drop(HTTP_PIPELINE_DROP_FULL);
		return 0;
	}
	if (queued == 0)
		bpf_map_update_elem(&http_pipelines, &conn, &http_pipeline_zero, BPF_ANY);
	struct http_pipeline *pl = bpf_map_lookup_elem(&http_pipelines, &conn);
	if (!pl) {
		http_count_pipeline_drop(HTTP_PIPELINE_DROP_FULL);
		return 0;
	}
	u32 idx = (pl->first + queued) & (H1_PIPELINE_DEPTH - 1);
	struct http_queued_req *q = &pl->q[idx];
	held->carry_len = 0;
	q->start_ns = now;
	q->method = method;
	bpf_probe_read_kernel(q->endpoint, p & (MAX_STRING_LEN - 1), buf);
	q->endpoint[p & (MAX_STRING_LEN - 1)] = '\0';
	held->queued = queued + 1;
	held->touched_ns = now;
	return q->endpoint;
}

static __always_inline void http_promote(struct http_req *req, u64 conn, u8 inbound)
{
	u64 now = bpf_ktime_get_ns();
	struct http_pipeline *pl = bpf_map_lookup_elem(&http_pipelines, &conn);
	if (!pl) {
		req->queued = 0;
		req->answered = 1;
		req->promoted = 0;
		req->touched_ns = now;
		return;
	}
	u32 idx = pl->first & (H1_PIPELINE_DEPTH - 1);
	struct http_queued_req *q = &pl->q[idx];
	req->start_ns = q->start_ns;
	req->method = q->method;
	__builtin_memcpy(req->endpoint, q->endpoint, MAX_STRING_LEN);
	pl->first = (idx + 1) & (H1_PIPELINE_DEPTH - 1);
	req->queued--;
	req->answered = 0;
	req->promoted = 1;
	req->touched_ns = now;
	if (!inbound)
		oncpu_begin_thread_request(ONCPU_KIND_HTTP1, conn, 0, req->start_ns);
}

static __always_inline void http_stash_method_fragment(void *base, u64 avail, u64 conn, u8 inbound)
{
	if (avail == 0 || avail >= HTTP_CARRY_LEN)
		return;
	u8 frag[HTTP_CARRY_LEN] = {};
	if (bpf_probe_read_user(frag, avail & 7, base) != 0)
		return;
	if (!h1_is_method_fragment(frag, (u32)avail))
		return;
	struct http_req *held = bpf_map_lookup_elem(&http_reqs, &conn);
	if (!held || held->inbound != inbound)
		return;
	held->carry_len = (u8)avail;
	__builtin_memcpy(held->carry, frag, sizeof(frag));
}

static __always_inline u32 http_join_method_fragment(u8 *buf, void *base, u32 read_len, u64 conn, u8 inbound)
{
	if (read_len < 8 || h1_method_tail_len(buf) == 0)
		return 0;
	struct http_req *held = bpf_map_lookup_elem(&http_reqs, &conn);
	if (!held || !held->carry_len || held->inbound != inbound)
		return 0;
	u32 k = held->carry_len & 7;
	held->carry_len = 0;
	if (k == 0 || bpf_probe_read_user(buf + k, read_len, base) != 0)
		return 0;
	u32 j;
#pragma unroll
	for (j = 0; j < 7; j++)
		if (j < k)
			buf[j] = (u8)held->carry[j];
	if (http_method_len(buf) == 0)
		return 0;
	return k;
}

__noinline int http_event_absorbed(s32 status_num)
{
	u32 slot = EVENT_BUF_TASK;
	struct event_slot *s = bpf_map_lookup_elem(&event_buf, &slot);
	if (!s)
		return 1;
	return agg_absorbed(&s->e, status_num);
}

__noinline int http_request_line_len(u32 read_len)
{
	u32 zero = 0;
	char *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	if (!buf)
		return 0;
	u32 p = 0;
	int spaces = 0;
	u32 i;
	for (i = 0; i < HTTP_INSPECT_LEN && i < read_len; i++) {
		u8 c = (u8)buf[i & (HTTP_SCAN_BUF_SIZE - 1)];
		if (c == '\r' || c == '\n' || c == 0)
			break;
		if (c == ' ') {
			spaces++;
			if (spaces == 2)
				break;
		}
		p++;
	}
	return (int)p;
}

__noinline int http_status_code(u32 read_len)
{
	u32 zero = 0;
	u8 *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	if (!buf)
		return -1;
	int code = 0;
	u32 si = 0;
	int seen_space = 0;
	u32 i;
	for (i = 0; i < HTTP_INSPECT_LEN && i < read_len && si < 3; i++) {
		u32 idx = i;
		barrier_var(idx);
		u8 c = buf[idx & (HTTP_SCAN_BUF_SIZE - 1)];
		if (!seen_space) {
			if (c == ' ')
				seen_space = 1;
			continue;
		}
		if (c < '0' || c > '9')
			break;
		code = code * 10 + (c - '0');
		si++;
	}
	return si == 3 ? code : -1;
}

static __always_inline void http_mark_emit_pending(void)
{
	u32 zero = 0;
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (st)
		st->emit_pending = 1;
}

static __always_inline void http_clear_emit_pending(void)
{
	u32 zero = 0;
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (st)
		st->emit_pending = 0;
}

static __always_inline void http_flush_event(void *ctx)
{
	u32 zero = 0;
	struct http_scan_state *st = bpf_map_lookup_elem(&http_scan_state, &zero);
	if (!st || !st->emit_pending)
		return;
	st->emit_pending = 0;
	u32 slot = EVENT_BUF_TASK;
	struct event_slot *s = bpf_map_lookup_elem(&event_buf, &slot);
	if (!s)
		return;
	if (ctx)
		capture_user_stack(ctx, s->e.pid, (u32)bpf_get_current_pid_tgid(), &s->e);
	emit_event(&s->e);
}

__noinline s64 http_request_at(u64 base_addr, u64 span, u32 transport, u64 conn, u64 peer_sk)
{
	void *base = (void *)base_addr;
	http_clear_emit_pending();
	u64 avail = span & 0xffffffffULL;
	barrier_var(avail);
	u32 seq = (u32)(span >> 32);
	u8 inbound = transport & HTTP_INBOUND;
	u8 seq_known = (transport & HTTP_SEQ_KNOWN) ? 1 : 0;
	u8 in_buffer = (transport & HTTP_IN_BUFFER) ? 1 : 0;
	transport &= ~HTTP_DIRECTION_FLAGS;
	if (!base)
		return -1;
	if (avail < HTTP_MIN_REQUEST_LEN) {
		http_stash_method_fragment(base, avail, conn, inbound ? 1 : 0);
		return -1;
	}

	u32 zero = 0;
	char *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	if (!buf)
		return -1;
	scratch_claim(SCRATCH_OWNER_HTTP_SCAN);
	u32 read_len = (avail < HTTP_INSPECT_LEN) ? (u32)avail : HTTP_INSPECT_LEN;
	if (bpf_probe_read_user(buf, read_len, base) != 0)
		return -1;

	u32 carried = 0;
	if (http_method_len((const u8 *)buf) == 0) {
		carried = http_join_method_fragment((u8 *)buf, base, read_len, conn, inbound ? 1 : 0);
		if (!carried)
			return -1;
		read_len += carried;
	}

	u32 p = (u32)http_request_line_len(read_len);
	if (p == 0)
		return -1;

	u64 now = request_id_now();
	u8 method = (u8)http_method_code((const u8 *)buf);
	char *endpoint;
	struct http_req *tail;
	struct http_req *held = bpf_map_lookup_elem(&http_reqs, &conn);
	if (held && http_req_holds_conn(held, inbound ? 1 : 0, now)) {
		if (held->inbound != (inbound ? 1 : 0))
			return 0;
		int at = h1_boundary_state(in_buffer, seq_known, held->req_boundary_known,
					   held->req_boundary_seq, seq - carried);
		if (at != H1_AT_BOUNDARY) {
			if (at == H1_OUT_OF_SYNC) {
				held->req_boundary_known = 0;
				http_count_pipeline_drop(HTTP_PIPELINE_DROP_UNFRAMED);
			}
			return 0;
		}
		endpoint = http_enqueue(held, conn, now, method, buf, p);
		if (!endpoint) {
			u64 dropped_len = http_scan_message(base, avail, 0, 0, 0);
			http_set_request_boundary(held, seq_known, seq, dropped_len);
			return (s64)dropped_len;
		}
		if (!scratch_held(SCRATCH_OWNER_HTTP_SCAN))
			endpoint[0] = '\0';
		tail = held;
	} else {
		if (held && held->queued)
			bpf_map_delete_elem(&http_pipelines, &conn);
		bpf_map_update_elem(&http_reqs, &conn, &http_req_zero, BPF_ANY);
		struct http_req *req = bpf_map_lookup_elem(&http_reqs, &conn);
		if (!req)
			return -1;
		req->start_ns = now;
		req->touched_ns = now;
		req->inbound = inbound ? 1 : 0;
		req->method = method;
		bpf_probe_read_kernel(req->endpoint, p & (MAX_STRING_LEN - 1), buf);
		if (!scratch_held(SCRATCH_OWNER_HTTP_SCAN)) {
			bpf_map_delete_elem(&http_reqs, &conn);
			return 0;
		}
		if (inbound)
			oncpu_begin_thread_request(ONCPU_KIND_HTTP1, conn, 0, now);
		endpoint = req->endpoint;
		tail = req;
	}

	u32 pid = agent_ns_tgid();
	struct event *e = get_event_buf_untagged();
	u64 len = http_scan_message(base, avail, e ? e->details : 0, 0, 0);
	http_set_request_boundary(tail, seq_known, seq, len);
	if (e) {
		e->timestamp = now;
		e->pid = pid;
		e->type = EVENT_HTTP_REQ;
		e->latency_ns = 0;
		e->error = 0;
		e->bytes = 0;
		e->tcp_state = transport | HTTP_ROLE_KNOWN | (inbound ? HTTP_ROLE_SERVER : 0);
		e->correlation_id = now;
		e->http_method = method;
		bpf_probe_read_kernel_str(e->target, sizeof(e->target), endpoint);
		if (!scratch_held(SCRATCH_OWNER_HTTP_SCAN))
			e->details[0] = '\0';
		fill_event_peer_sk(e, peer_sk);
		if (!http_event_absorbed(0))
			http_mark_emit_pending();
	}
	return (s64)len;
}

static __always_inline int http_starts_message(void *base, u64 avail, int response)
{
	u8 peek[8] = {};
	if (avail < sizeof(peek) || bpf_probe_read_user(peek, sizeof(peek), base) != 0)
		return 0;
	if (response)
		return peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' &&
		       peek[4] == '/' && peek[5] == '1' && peek[6] == '.';
	return http_method_len(peek) > 0;
}

static __always_inline u64 http_resume_offset(u64 conn, u8 inbound, int response,
					      u8 seq_known, u32 seq, u64 avail)
{
	if (!seq_known)
		return 0;
	struct http_req *r = bpf_map_lookup_elem(&http_reqs, &conn);
	if (!r || r->answered)
		return 0;
	if (response)
		return (r->inbound != inbound && r->promoted) ?
			h1_resume_offset(r->resp_boundary_known, r->resp_boundary_seq, seq, avail) : 0;
	return r->inbound == inbound ?
		h1_resume_offset(r->req_boundary_known, r->req_boundary_seq, seq, avail) : 0;
}

static __always_inline int http_emit_request_seq(void *ctx, void *base, u64 avail,
						 u8 transport, u64 conn, u8 seq_known, u32 seq,
						 u64 peer_sk)
{
	u64 skip = http_resume_offset(conn, (transport & HTTP_INBOUND) ? 1 : 0, 0, seq_known, seq, avail);
	if (seq_known)
		transport |= HTTP_SEQ_KNOWN;
	s64 len = http_request_at((u64)base + skip, http_pack_span(avail - skip, seq + (u32)skip),
				  transport, conn, peer_sk);
	http_flush_event(ctx);
	if (len < 0)
		return 0;
	u64 off = h1_next_offset(skip, (u64)len, avail);
	u32 k;
#pragma unroll
	for (k = 1; k < H1_MAX_MESSAGES; k++) {
		if (!off)
			return 1;
		len = http_request_at((u64)base + off, http_pack_span(avail - off, seq + (u32)off),
				      transport | HTTP_IN_BUFFER, conn, peer_sk);
		http_flush_event(0);
		if (len < 0)
			return 1;
		off = h1_next_offset(off, (u64)len, avail);
	}
	if (off && http_starts_message((char *)base + off, avail - off, 0))
		http_count_pipeline_drop(HTTP_PIPELINE_DROP_CAP);
	return 1;
}

static __always_inline int http_emit_request(void *ctx, void *base, u64 avail,
					     u8 transport, u64 conn, u64 peer_sk)
{
	return http_emit_request_seq(ctx, base, avail, transport, conn, 0, 0, peer_sk);
}

static __always_inline void h2_refuse_unconfirmed(u64 conn)
{
	u8 *state = bpf_map_lookup_elem(&h2_conns, &conn);
	if (state && *state == H2_CONN_UNCONFIRMED)
		*state = H2_CONN_REFUSED;
}

#define HTTP_RESP_NONE     -1
#define HTTP_RESP_UNPAIRED -2

__noinline s64 http_response_at(u64 base_addr, u64 span, u32 transport, u64 conn, u64 peer_sk)
{
	void *base = (void *)base_addr;
	http_clear_emit_pending();
	u64 len = span & 0xffffffffULL;
	barrier_var(len);
	u32 seq = (u32)(span >> 32);
	u8 inbound = transport & HTTP_INBOUND;
	u8 seq_known = (transport & HTTP_SEQ_KNOWN) ? 1 : 0;
	u8 in_buffer = (transport & HTTP_IN_BUFFER) ? 1 : 0;
	transport &= ~HTTP_DIRECTION_FLAGS;
	if (!base || len == 0)
		return HTTP_RESP_NONE;

	u32 read_len = len < HTTP_INSPECT_LEN ? (u32)len : HTTP_INSPECT_LEN;

	u32 zero = 0;
	u8 *buf = bpf_map_lookup_elem(&http_scan_buf, &zero);
	if (!buf)
		return HTTP_RESP_NONE;
	scratch_claim(SCRATCH_OWNER_HTTP_SCAN);
	if (bpf_probe_read_user(buf, read_len, base) != 0)
		return HTTP_RESP_NONE;

	if (read_len < 7 ||
	    !(buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T' && buf[3] == 'P' &&
	      buf[4] == '/' && buf[5] == '1' && buf[6] == '.')) {
		http_peer_spoke(conn, inbound ? 1 : 0);
		return HTTP_RESP_NONE;
	}

	s32 status_num = http_status_code(read_len);
	if (!scratch_held(SCRATCH_OWNER_HTTP_SCAN))
		return HTTP_RESP_NONE;
	if (status_num < 0) {
		http_peer_spoke(conn, inbound ? 1 : 0);
		return HTTP_RESP_NONE;
	}
	char status[4] = {
		(char)('0' + status_num / 100),
		(char)('0' + (status_num / 10) % 10),
		(char)('0' + status_num % 10),
		'\0',
	};

	if (status[0] == '1') {
		if (status_num == 101) {
			u8 upgraded = H2_CONN_UPGRADED;
			bpf_map_update_elem(&h2_conns, &conn, &upgraded, BPF_ANY);
			return HTTP_RESP_UNPAIRED;
		}
		u64 interim_len = http_scan_message(base, len, 0, (u32)status_num, 0);
		struct http_req *waiting = bpf_map_lookup_elem(&http_reqs, &conn);
		if (waiting && waiting->promoted && interim_len &&
		    h1_boundary_state(in_buffer, seq_known, waiting->resp_boundary_known,
				      waiting->resp_boundary_seq, seq) == H1_AT_BOUNDARY) {
			waiting->resp_boundary_known = seq_known;
			waiting->resp_boundary_seq = seq + (u32)interim_len;
		}
		return (s64)interim_len;
	}

	if (!inbound)
		h2_refuse_unconfirmed(conn);

	u32 pid = agent_ns_tgid();

	struct http_req *req = bpf_map_lookup_elem(&http_reqs, &conn);
	if (!req || !http_response_matches(req->answered, req->inbound, inbound ? 1 : 0))
		return HTTP_RESP_UNPAIRED;
	if (req->promoted) {
		int at = h1_boundary_state(in_buffer, seq_known, req->resp_boundary_known,
					   req->resp_boundary_seq, seq);
		if (at == H1_OUT_OF_SYNC)
			http_abandon_pipeline(req, conn, 1);
		if (at != H1_AT_BOUNDARY)
			return HTTP_RESP_UNPAIRED;
	}

	u64 latency_ns = calc_latency(req->start_ns);
	u8 head = req->method == HTTP_METHOD_HEAD;
	if (!inbound)
		oncpu_finish_thread_request(ONCPU_KIND_HTTP1, conn, req->start_ns, latency_ns);

	struct event *e = get_event_buf();
	if (e) {
		e->timestamp = bpf_ktime_get_ns();
		e->pid = pid;
		e->type = EVENT_HTTP_RESP;
		e->latency_ns = latency_ns;
		e->error = status_num >= 500 ? status_num : 0;
		e->bytes = len;
		e->tcp_state = transport | HTTP_ROLE_KNOWN | (inbound ? 0 : HTTP_ROLE_SERVER);
		e->correlation_id = req->start_ns;
		e->http_method = req->method;
		bpf_probe_read_kernel_str(e->target, sizeof(e->target), req->endpoint);
		bpf_probe_read_kernel_str(e->details, sizeof(e->details), status);
		fill_event_peer_sk(e, peer_sk);
		if (!http_event_absorbed(status_num))
			http_mark_emit_pending();
	}
	if (req->queued) {
		u64 framed = http_scan_message(base, len, 0, (u32)status_num, head);
		if (!h1_can_follow(framed, len, seq_known)) {
			http_abandon_pipeline(req, conn, 0);
			return 0;
		}
		req->resp_boundary_known = seq_known;
		req->resp_boundary_seq = seq + (u32)framed;
		http_promote(req, conn, inbound);
		return (s64)framed;
	}
	req->answered = 1;
	req->promoted = 0;
	req->touched_ns = bpf_ktime_get_ns();
	return 0;
}

static __always_inline int http_emit_response_seq(void *ctx, void *base, u64 len,
						  u8 transport, u64 conn, u8 seq_known, u32 seq,
						  u64 peer_sk)
{
	u64 skip = http_resume_offset(conn, (transport & HTTP_INBOUND) ? 1 : 0, 1, seq_known, seq, len);
	if (seq_known)
		transport |= HTTP_SEQ_KNOWN;
	s64 flen = http_response_at((u64)base + skip, http_pack_span(len - skip, seq + (u32)skip),
				    transport, conn, peer_sk);
	http_flush_event(ctx);
	if (flen < 0)
		return 0;
	u64 off = h1_next_offset(skip, (u64)flen, len);
	u32 k;
#pragma unroll
	for (k = 1; k < H1_MAX_MESSAGES; k++) {
		if (!off)
			return 1;
		flen = http_response_at((u64)base + off, http_pack_span(len - off, seq + (u32)off),
					transport | HTTP_IN_BUFFER, conn, peer_sk);
		http_flush_event(0);
		if (flen < 0)
			return 1;
		off = h1_next_offset(off, (u64)flen, len);
	}
	if (off && http_starts_message((char *)base + off, len - off, 1))
		http_count_pipeline_drop(HTTP_PIPELINE_DROP_CAP);
	return 1;
}

static __always_inline int http_emit_response(void *ctx, void *base, u64 len,
					      u8 transport, u64 conn, u64 peer_sk)
{
	return http_emit_response_seq(ctx, base, len, transport, conn, 0, 0, peer_sk);
}

SEC("kprobe/tcp_sendmsg")
int kprobe_http_tcp_sendmsg(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 sk = (u64)PT_REGS_PARM1(ctx);
	oncpu_note_socket(sk);
	struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
	u64 avail = 0;
	void *base = msghdr_user_base(msg, &avail);
	u32 seq = 0;
	u8 seq_known = tcp_write_seq(sk, &seq) ? 1 : 0;
	if (!http_emit_request_seq(ctx, base, avail, HTTP_TRANSPORT_PLAINTEXT, sk, seq_known, seq, sk))
		http_emit_response_seq(ctx, base, avail, HTTP_TRANSPORT_PLAINTEXT, sk, seq_known, seq, sk);
	return 0;
}

SEC("kprobe/tcp_recvmsg")
int kprobe_http_tcp_recvmsg(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;

	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
	u64 avail = 0;
	void *base = msghdr_user_base(msg, &avail);
	if (!base)
		return 0;

	struct tcp_recv_state st = {
		.buf = (u64)base,
		.conn = (u64)PT_REGS_PARM1(ctx),
		.out_len = avail,
	};
	st.seq_known = tcp_copied_seq(st.conn, &st.copied_seq);
	bpf_map_update_elem(&http_recv_base, &key, &st, BPF_ANY);
	struct ssl_read_state *tls = bpf_map_lookup_elem(&ssl_read_args, &key);
	if (tls)
		oncpu_alias_socket(st.conn, process_scoped_id(tls->conn));
	return 0;
}

static __always_inline int http_tcp_recvmsg_return(void *ctx, long rc)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct tcp_recv_state *st = bpf_map_lookup_elem(&http_recv_base, &key);
	if (!st)
		return 0;
	void *base = (void *)st->buf;
	u64 sk = st->conn;
	u64 first_seg = st->out_len;
	u32 seq_known = st->seq_known;
	u32 copied_seq = st->copied_seq;
	bpf_map_delete_elem(&http_recv_base, &key);

	s32 ret = (s32)rc;
	if (ret <= 0)
		return 0;
	if (tcp_recv_was_peek(sk, seq_known, copied_seq))
		return 0;
	u64 n = (u64)ret;
	if (first_seg < n)
		n = first_seg;
	oncpu_note_socket(sk);
	u8 seq_valid = seq_known ? 1 : 0;
	if (!http_emit_response_seq(ctx, base, n, HTTP_TRANSPORT_PLAINTEXT | HTTP_INBOUND, sk,
				    seq_valid, copied_seq, sk))
		http_emit_request_seq(ctx, base, n, HTTP_TRANSPORT_PLAINTEXT | HTTP_INBOUND, sk,
				      seq_valid, copied_seq, sk);
	return 0;
}

SEC("kretprobe/tcp_recvmsg")
int kretprobe_http_tcp_recvmsg(struct pt_regs *ctx)
{
	long rc = PT_REGS_RC(ctx);
	return http_tcp_recvmsg_return(ctx, rc);
}

SEC("fexit/tcp_recvmsg")
int fexit_http_tcp_recvmsg(u64 *ctx)
{
	u64 rc = 0;
	bpf_get_func_ret(ctx, &rc);
	return http_tcp_recvmsg_return(ctx, (long)rc);
}

static __always_inline void h2_emit_frames(void *base, u64 avail, u64 conn,
					   u32 dir, u8 transport, u64 peer_sk);

#define SSL_TLS_PEEK 16

static __always_inline int ssl_write_dispatch(struct pt_regs *ctx, u64 ssl, void *base, u64 num,
					      u64 since)
{
	if (!base || num == 0)
		return 0;
	ssl = process_scoped_id(ssl);
	u64 peer = tls_peer_sk(ssl, 0, since);
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(ssl);

	u8 peek[SSL_TLS_PEEK] = {};
	u32 plen = num < sizeof(peek) ? (u32)num : sizeof(peek);
	if (bpf_probe_read_user(peek, plen, base) != 0)
		return 0;

	if (http_method_len(peek) > 0)
		http_emit_request(ctx, base, num, HTTP_TRANSPORT_TLS, ssl, peer);
	else if (peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' &&
		 peek[4] == '/' && peek[5] == '1' && peek[6] == '.')
		http_emit_response(ctx, base, num, HTTP_TRANSPORT_TLS, ssl, peer);
	else {
		http_peer_spoke(ssl, 0);
		h2_emit_frames(base, num, ssl, H2_DIR_EGRESS,
			       HTTP_TRANSPORT_H2_TLS, peer);
	}
	return 0;
}

static __always_inline int ssl_write_stash(u64 ssl, u64 buf, u64 out_len)
{
	if (!http_should_trace())
		return 0;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);
	struct ssl_read_state st = {
		.buf = buf,
		.conn = ssl,
		.out_len = out_len,
		.entry_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&ssl_write_args, &key, &st, BPF_ANY);
	return 0;
}

static __always_inline struct ssl_read_state *ssl_write_pending(u64 *key)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	*key = get_key(pid, tid);
	return bpf_map_lookup_elem(&ssl_write_args, key);
}

SEC("uprobe/SSL_write")
int uprobe_SSL_write(struct pt_regs *ctx)
{
	u64 ssl = (u64)PT_REGS_PARM1(ctx);
	u64 buf = (u64)PT_REGS_PARM2(ctx);
	u64 key;
	struct ssl_read_state *outer = ssl_write_pending(&key);
	if (outer && outer->out_len && outer->conn == ssl)
		return 0;
	return ssl_write_stash(ssl, buf, 0);
}

SEC("uretprobe/SSL_write")
int uretprobe_SSL_write(struct pt_regs *ctx)
{
	s64 ret = PT_REGS_RC_INT(ctx);
	u64 key;
	struct ssl_read_state *st = ssl_write_pending(&key);
	if (!st || st->out_len)
		return 0;
	void *base = (void *)st->buf;
	u64 conn = st->conn;
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_write_args, &key);
	if (ret <= 0)
		return 0;
	return ssl_write_dispatch(ctx, conn, base, (u64)ret, since);
}

SEC("uprobe/SSL_write_ex")
int uprobe_SSL_write_ex(struct pt_regs *ctx)
{
	u64 ssl = (u64)PT_REGS_PARM1(ctx);
	u64 buf = (u64)PT_REGS_PARM2(ctx);
	u64 out_len = (u64)PT_REGS_PARM4(ctx);
	if (!out_len)
		return 0;
	return ssl_write_stash(ssl, buf, out_len);
}

SEC("uretprobe/SSL_write_ex")
int uretprobe_SSL_write_ex(struct pt_regs *ctx)
{
	s64 rc = PT_REGS_RC_INT(ctx);
	u64 key;
	struct ssl_read_state *st = ssl_write_pending(&key);
	if (!st || !st->out_len)
		return 0;
	void *base = (void *)st->buf;
	u64 conn = st->conn;
	u64 out_len = st->out_len;
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_write_args, &key);
	if (rc != 1)
		return 0;
	u64 n = 0;
	if (bpf_probe_read_user(&n, sizeof(n), (void *)out_len) != 0 || n > MAX_TRANSFER_BYTES)
		return 0;
	return ssl_write_dispatch(ctx, conn, base, n, since);
}

static __always_inline int ssl_read_stash(u64 ssl, u64 buf, u64 out_len)
{
	if (!http_should_trace() && !ssl_hs_undecided(ssl))
		return 0;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);
	struct ssl_read_state st = {
		.buf = buf,
		.conn = ssl,
		.out_len = out_len,
		.entry_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&ssl_read_args, &key, &st, BPF_ANY);
	return 0;
}

static __always_inline int ssl_read_complete(struct pt_regs *ctx, void *base, u64 conn, u64 n,
					     u64 since)
{
	if (n == 0 || n > MAX_TRANSFER_BYTES)
		return 0;
	ssl_hs_settle(ctx, conn);
	if (!http_should_trace())
		return 0;
	conn = process_scoped_id(conn);
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(conn);
	u64 peer = tls_peer_sk(conn, 1, since);

	u8 peek[SSL_TLS_PEEK] = {};
	u32 plen = n < sizeof(peek) ? ((u32)n & (SSL_TLS_PEEK - 1)) : sizeof(peek);
	if (bpf_probe_read_user(peek, plen, base) != 0)
		return 0;

	if (peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' &&
	    peek[4] == '/' && peek[5] == '1' && peek[6] == '.')
		http_emit_response(ctx, base, n, HTTP_TRANSPORT_TLS | HTTP_INBOUND, conn, peer);
	else if (http_method_len(peek) > 0)
		http_emit_request(ctx, base, n, HTTP_TRANSPORT_TLS | HTTP_INBOUND, conn, peer);
	else {
		http_peer_spoke(conn, 1);
		h2_emit_frames(base, n, conn, H2_DIR_INGRESS,
			       HTTP_TRANSPORT_H2_TLS, peer);
	}
	return 0;
}

static __always_inline struct ssl_read_state *ssl_read_pending(u64 *key)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	*key = get_key(pid, tid);
	return bpf_map_lookup_elem(&ssl_read_args, key);
}

SEC("uprobe/SSL_read")
int uprobe_SSL_read(struct pt_regs *ctx)
{
	u64 ssl = (u64)PT_REGS_PARM1(ctx);
	u64 buf = (u64)PT_REGS_PARM2(ctx);
	u64 key;
	struct ssl_read_state *outer = ssl_read_pending(&key);
	if (outer && outer->out_len && outer->conn == ssl)
		return 0;
	return ssl_read_stash(ssl, buf, 0);
}

SEC("uretprobe/SSL_read")
int uretprobe_SSL_read(struct pt_regs *ctx)
{
	s64 ret = PT_REGS_RC_INT(ctx);
	u64 key;
	struct ssl_read_state *st = ssl_read_pending(&key);
	if (!st || st->out_len)
		return 0;
	void *base = (void *)st->buf;
	u64 conn = st->conn;
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_read_args, &key);
	if (ret <= 0)
		return 0;
	return ssl_read_complete(ctx, base, conn, (u64)ret, since);
}

SEC("uprobe/SSL_read_ex")
int uprobe_SSL_read_ex(struct pt_regs *ctx)
{
	u64 ssl = (u64)PT_REGS_PARM1(ctx);
	u64 buf = (u64)PT_REGS_PARM2(ctx);
	u64 out_len = (u64)PT_REGS_PARM4(ctx);
	if (!out_len)
		return 0;
	return ssl_read_stash(ssl, buf, out_len);
}

SEC("uretprobe/SSL_read_ex")
int uretprobe_SSL_read_ex(struct pt_regs *ctx)
{
	s64 rc = PT_REGS_RC_INT(ctx);
	u64 key;
	struct ssl_read_state *st = ssl_read_pending(&key);
	if (!st || !st->out_len)
		return 0;
	void *base = (void *)st->buf;
	u64 conn = st->conn;
	u64 out_len = st->out_len;
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_read_args, &key);
	if (rc != 1)
		return 0;
	u64 n = 0;
	if (bpf_probe_read_user(&n, sizeof(n), (void *)out_len) != 0)
		return 0;
	return ssl_read_complete(ctx, base, conn, n, since);
}

SEC("uprobe/gnutls_record_send")
int uprobe_gnutls_record_send(struct pt_regs *ctx)
{
	u64 session = (u64)PT_REGS_PARM1(ctx);
	u64 buf = (u64)PT_REGS_PARM2(ctx);
	return ssl_write_stash(session, buf, 0);
}

SEC("uretprobe/gnutls_record_send")
int uretprobe_gnutls_record_send(struct pt_regs *ctx)
{
	s64 ret = PT_REGS_RC(ctx);
	u64 key;
	struct ssl_read_state *st = ssl_write_pending(&key);
	if (!st)
		return 0;
	void *base = (void *)st->buf;
	u64 session = process_scoped_id(st->conn);
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_write_args, &key);
	if (ret <= 0 || (u64)ret > MAX_TRANSFER_BYTES)
		return 0;
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(session);
	u64 peer = tls_peer_sk(session, 0, since);
	if (!http_emit_request(ctx, base, (u64)ret, HTTP_TRANSPORT_TLS, session, peer))
		http_emit_response(ctx, base, (u64)ret, HTTP_TRANSPORT_TLS, session, peer);
	return 0;
}

SEC("uprobe/gnutls_record_recv")
int uprobe_gnutls_record_recv(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);
	struct ssl_read_state st = {
		.buf = (u64)PT_REGS_PARM2(ctx),
		.conn = (u64)PT_REGS_PARM1(ctx),
		.entry_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&ssl_read_args, &key, &st, BPF_ANY);
	return 0;
}

SEC("uretprobe/gnutls_record_recv")
int uretprobe_gnutls_record_recv(struct pt_regs *ctx)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);
	struct ssl_read_state *st = bpf_map_lookup_elem(&ssl_read_args, &key);
	if (!st)
		return 0;
	void *base = (void *)st->buf;
	u64 conn = process_scoped_id(st->conn);
	u64 since = st->entry_ns;
	bpf_map_delete_elem(&ssl_read_args, &key);
	s64 ret = PT_REGS_RC(ctx);
	if (ret <= 0)
		return 0;
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(conn);
	u64 peer = tls_peer_sk(conn, 1, since);
	if (!http_emit_response(ctx, base, (u64)ret, HTTP_TRANSPORT_TLS | HTTP_INBOUND, conn, peer))
		http_emit_request(ctx, base, (u64)ret, HTTP_TRANSPORT_TLS | HTTP_INBOUND, conn, peer);
	return 0;
}

SEC("uprobe/gnutls_deinit")
int uprobe_gnutls_deinit(struct pt_regs *ctx)
{
	tls_forget_l7((u64)PT_REGS_PARM1(ctx));
	tls_hs_forget(ctx, (u64)PT_REGS_PARM1(ctx));
	return 0;
}
