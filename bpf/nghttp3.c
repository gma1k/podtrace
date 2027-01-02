// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "oncpu.h"


#define NGHTTP3_NV_STRIDE 40
#define NGHTTP3_NV_MAX    32

struct nghttp3_nv_prefix {
	u64 name;
	u64 value;
	u64 namelen;
	u64 valuelen;
};

struct nghttp3_iter_ctx {
	u64 nva;
	u32 count;
};

static __always_inline u32 nghttp3_clamp_len(u64 v, u32 max)
{
	u32 n = (u32)v;
	asm volatile("" : "+r"(n));
	if (n > max)
		n = max;
	asm volatile("" : "+r"(n));
	return n;
}

static __always_inline u16 nghttp3_parse_status(u64 val_ptr, u64 val_len)
{
	if (val_len != 3)
		return 0;
	char d[3];
	if (bpf_probe_read_user(d, sizeof(d), (void *)val_ptr) != 0)
		return 0;
	if (d[0] < '0' || d[0] > '9' || d[1] < '0' || d[1] > '9' ||
	    d[2] < '0' || d[2] > '9')
		return 0;
	return (u16)((d[0] - '0') * 100 + (d[1] - '0') * 10 + (d[2] - '0'));
}

static __always_inline void nghttp3_capture_hdr_rec(struct h3_txn_record *rec,
						    const char *nm, u32 nlen,
						    u64 val_ptr, u64 val_len)
{
#pragma unroll
	for (int slot = 0; slot < H3_HDR_SLOTS; slot++) {
		u32 k = slot;
		struct h3_hdr_name *want = bpf_map_lookup_elem(&h3_hdr_names, &k);
		if (!want || want->len == 0 || want->len != nlen)
			continue;
		u32 diff = 0;
#pragma unroll
		for (int i = 0; i < H3_HDR_NAME_MAX; i++)
			diff |= (u32)((((u8)nm[i]) | 0x20) ^ (((u8)want->name[i]) | 0x20));
		if (diff)
			continue;
		u32 vn = nghttp3_clamp_len(val_len, H3_HDR_VAL_MAX);
		if (bpf_probe_read_user(rec->hdr_val[slot], vn, (void *)val_ptr) == 0)
			rec->hdr_vlen[slot] = (u8)vn;
		return;
	}
}

static __noinline int nghttp3_nv_step(u32 idx, struct nghttp3_iter_ctx *c)
{
	if (idx >= c->count)
		return 1;
	struct nghttp3_nv_prefix nv;
	void *addr = (void *)(c->nva + (u64)idx * NGHTTP3_NV_STRIDE);
	if (bpf_probe_read_user(&nv, sizeof(nv), addr) != 0)
		return 1;
	if (!nv.name || !nv.value || nv.namelen == 0 ||
	    nv.namelen > H3_HDR_NAME_MAX)
		return 0;

	u32 zero = 0;
	struct h3_txn_scratch *s = bpf_map_lookup_elem(&h3_txn_scratch_map, &zero);
	if (!s)
		return 1;
	struct h3_txn_record *rec = &s->rec;

	char nm[2 * H3_HDR_NAME_MAX] = {};
	u32 nlen = (u32)nv.namelen;
	if (nlen == 0 || nlen > H3_HDR_NAME_MAX)
		return 0;
	asm volatile("" : "+r"(nlen));
	nlen &= (2 * H3_HDR_NAME_MAX) - 1;
	if (bpf_probe_read_user(nm, nlen, (void *)nv.name) != 0)
		return 0;

	if (nlen == 7 && nm[0] == ':' && nm[1] == 'm' && nm[2] == 'e' &&
	    nm[3] == 't' && nm[4] == 'h' && nm[5] == 'o' && nm[6] == 'd') {
		u32 n = nghttp3_clamp_len(nv.valuelen, H3_TXN_METHOD_MAX);
		if (n && bpf_probe_read_user(rec->method, n, (void *)nv.value) == 0)
			rec->method_len = (u8)n;
		return 0;
	}
	if (nlen == 5 && nm[0] == ':' && nm[1] == 'p' && nm[2] == 'a' &&
	    nm[3] == 't' && nm[4] == 'h') {
		u32 n = nghttp3_clamp_len(nv.valuelen, H3_TXN_PATH_MAX);
		if (n && bpf_probe_read_user(rec->path, n, (void *)nv.value) == 0)
			rec->path_len = (u16)n;
		return 0;
	}
	if (nlen == 7 && nm[0] == ':' && nm[1] == 's' && nm[2] == 't' &&
	    nm[3] == 'a' && nm[4] == 't' && nm[5] == 'u' && nm[6] == 's') {
		rec->status = nghttp3_parse_status(nv.value, nv.valuelen);
		return 0;
	}
	if (nlen == 11 && nm[0] == 't' && nm[1] == 'r' && nm[2] == 'a' &&
	    nm[3] == 'c' && nm[4] == 'e' && nm[5] == 'p' && nm[6] == 'a' &&
	    nm[7] == 'r' && nm[8] == 'e' && nm[9] == 'n' && nm[10] == 't') {
		u32 n = nghttp3_clamp_len(nv.valuelen, H3_TXN_TP_MAX);
		if (n && bpf_probe_read_user(rec->traceparent, n, (void *)nv.value) == 0)
			rec->tp_len = (u8)n;
		return 0;
	}
	nghttp3_capture_hdr_rec(rec, nm, nlen, nv.value, nv.valuelen);
	return 0;
}

static __always_inline struct h3_txn_record *nghttp3_collect(u64 nva, u64 nvlen)
{
	if (!nva || nvlen == 0)
		return NULL;
	u32 zero = 0;
	struct h3_txn_scratch *s = bpf_map_lookup_elem(&h3_txn_scratch_map, &zero);
	if (!s)
		return NULL;
	struct h3_txn_record *rec = &s->rec;
	scratch_claim(SCRATCH_OWNER_H3_TXN);
	__builtin_memset(rec, 0, sizeof(*rec));

	u32 count = nvlen > NGHTTP3_NV_MAX ? NGHTTP3_NV_MAX : (u32)nvlen;
	struct nghttp3_iter_ctx c = { .nva = nva, .count = count };
	for (u32 i = 0; i < NGHTTP3_NV_MAX; i++) {
		if (nghttp3_nv_step(i, &c))
			break;
	}

	if (rec->method_len == 0 && rec->path_len == 0 && rec->status == 0)
		return NULL;
	return rec;
}

static __always_inline struct h3_adapter_stream_key
h3_adapter_key(u64 conn, u64 stream_id)
{
	struct h3_adapter_stream_key k = {
		.tgid = agent_ns_tgid(),
		.conn = conn,
		.stream_id = stream_id,
	};
	return k;
}

static const struct h3_txn_record h3_txn_record_zero = {};

static __always_inline void h3_txn_output(const struct h3_txn_record *rec, int from_scratch)
{
	struct h3_txn_record *out = bpf_ringbuf_reserve(&h3_txn_events, sizeof(*out), 0);
	if (!out)
		return;
	if (bpf_probe_read_kernel(out, sizeof(*out), rec) != 0 ||
	    (from_scratch && !scratch_held(SCRATCH_OWNER_H3_TXN))) {
		bpf_ringbuf_discard(out, 0);
		return;
	}
	bpf_ringbuf_submit(out, 0);
}

static __always_inline void h3_adapter_emit(struct h3_txn_record *rec,
					    u8 is_client, u8 flags, int from_scratch)
{
	rec->cgroup_id = bpf_get_current_cgroup_id();
	rec->pid = agent_ns_tgid();
	rec->is_client = is_client;
	rec->flags = flags;
	h3_txn_output(rec, from_scratch);
}

static __always_inline u64 h3_adapter_epoch(u64 conn)
{
	struct h3_conn_key ck = { .tgid = agent_ns_tgid(), .conn = conn };
	u64 *epoch = bpf_map_lookup_elem(&h3_conn_epoch, &ck);
	return epoch ? *epoch : 0;
}

static __always_inline void h3_adapter_mark_client(u64 conn)
{
	if (!conn)
		return;
	struct h3_conn_key ck = { .tgid = agent_ns_tgid(), .conn = conn };
	struct h3_adapter_mark m = { .epoch = h3_adapter_epoch(conn), .ts = bpf_ktime_get_ns() };
	bpf_map_update_elem(&h3_adapter_client_conns, &ck, &m, BPF_ANY);
}

static __always_inline int h3_adapter_is_client(u64 conn)
{
	struct h3_conn_key ck = { .tgid = agent_ns_tgid(), .conn = conn };
	struct h3_adapter_mark *m = bpf_map_lookup_elem(&h3_adapter_client_conns, &ck);
	return m && m->epoch == h3_adapter_epoch(conn);
}

static __always_inline void h3_adapter_stream_finished(struct h3_adapter_stream_key *k, u64 conn)
{
	bpf_map_delete_elem(&h3_adapter_streams, k);
	struct h3_adapter_mark m = { .epoch = h3_adapter_epoch(conn), .ts = bpf_ktime_get_ns() };
	bpf_map_update_elem(&h3_adapter_done, k, &m, BPF_ANY);
}

static __always_inline int h3_adapter_stream_was_finished(struct h3_adapter_stream_key *k, u64 conn)
{
	struct h3_adapter_mark *m = bpf_map_lookup_elem(&h3_adapter_done, k);
	if (!m)
		return 0;
	if (m->epoch == h3_adapter_epoch(conn) &&
	    bpf_ktime_get_ns() - m->ts <= H3_ADAPTER_DONE_TTL_NS)
		return 1;
	bpf_map_delete_elem(&h3_adapter_done, k);
	return 0;
}

static __always_inline struct h3_txn_record *
h3_adapter_live_stream(struct h3_adapter_stream_key *k, u64 conn)
{
	struct h3_txn_record *st = bpf_map_lookup_elem(&h3_adapter_streams, k);
	if (!st)
		return NULL;
	u64 deleted = h3_adapter_epoch(conn);
	if (deleted && st->timestamp <= deleted) {
		bpf_map_delete_elem(&h3_adapter_streams, k);
		return NULL;
	}
	return st;
}

static __always_inline void h3_adapter_first_inbound(u64 conn, u64 stream_id)
{
	struct h3_adapter_stream_key k = h3_adapter_key(conn, stream_id);
	struct h3_txn_record *st = h3_adapter_live_stream(&k, conn);
	if (!st) {
		if ((stream_id & 3) != 0)
			return;
		if (h3_adapter_is_client(conn) || h3_adapter_stream_was_finished(&k, conn))
			return;
		bpf_map_update_elem(&h3_adapter_streams, &k, &h3_txn_record_zero, BPF_ANY);
		struct h3_txn_record *rec = bpf_map_lookup_elem(&h3_adapter_streams, &k);
		if (!rec)
			return;
		rec->timestamp = request_id_now();
		rec->flags = H3_ADAPTER_KIND_ARRIVAL;
		rec->adapter_conn = conn;
		rec->adapter_stream = stream_id;
		oncpu_begin_thread_request(ONCPU_KIND_H3, conn, stream_id, rec->timestamp);
		return;
	}
	if (st->flags != H3_ADAPTER_KIND_REQUEST)
		return;
	u64 now = bpf_ktime_get_ns();
	st->latency_ns = now > st->timestamp ? now - st->timestamp : 0;
	st->status = 0;
	h3_adapter_emit(st, 1, 0, 0);
	bpf_map_delete_elem(&h3_adapter_streams, &k);
}

static __always_inline void h3_adapter_stash_request(struct h3_txn_record *rec,
						     u64 conn, u64 stream_id, int from_scratch)
{
	struct h3_adapter_stream_key k = h3_adapter_key(conn, stream_id);
	rec->timestamp = bpf_ktime_get_ns();
	rec->flags = H3_ADAPTER_KIND_REQUEST;
	rec->adapter_conn = conn;
	rec->adapter_stream = stream_id;
	bpf_map_update_elem(&h3_adapter_streams, &k, rec, BPF_ANY);
	if (from_scratch && !scratch_held(SCRATCH_OWNER_H3_TXN))
		bpf_map_delete_elem(&h3_adapter_streams, &k);
}

static __always_inline void h3_adapter_respond(struct h3_txn_record *rec,
					       u64 conn, u64 stream_id)
{
	u64 now = bpf_ktime_get_ns();
	rec->timestamp = now;
	rec->adapter_conn = conn;
	rec->adapter_stream = stream_id;
	struct h3_adapter_stream_key k = h3_adapter_key(conn, stream_id);
	struct h3_txn_record *st = h3_adapter_live_stream(&k, conn);
	if (st && st->flags == H3_ADAPTER_KIND_ARRIVAL) {
		rec->timestamp = st->timestamp;
		rec->latency_ns = now > st->timestamp ? now - st->timestamp : 0;
		oncpu_finish_thread_request(ONCPU_KIND_H3, conn, rec->timestamp, rec->latency_ns);
	}
	h3_adapter_stream_finished(&k, conn);
	h3_adapter_emit(rec, 0, H3_TXN_F_RESP_ONLY, 1);
}

static __always_inline void h3_adapter_abandon(u64 conn, u64 stream_id)
{
	struct h3_adapter_stream_key k = h3_adapter_key(conn, stream_id);
	struct h3_txn_record *st = h3_adapter_live_stream(&k, conn);
	if (!st)
		return;
	u64 now = bpf_ktime_get_ns();
	st->latency_ns = now > st->timestamp ? now - st->timestamp : 0;
	st->status = 0;
	if (st->flags == H3_ADAPTER_KIND_ARRIVAL) {
		oncpu_finish_thread_request(ONCPU_KIND_H3, conn, st->timestamp, st->latency_ns);
		h3_adapter_emit(st, 0, H3_TXN_F_RESP_ONLY | H3_TXN_F_ABORTED, 0);
	} else if (st->flags == H3_ADAPTER_KIND_REQUEST) {
		h3_adapter_emit(st, 1, H3_TXN_F_ABORTED, 0);
	}
	h3_adapter_stream_finished(&k, conn);
}

static __always_inline void h3_adapter_abandon_conn_request(u64 conn)
{
	struct oncpu_thread_request *r = bpf_map_lookup_elem(&oncpu_conn_requests, &conn);
	if (r && r->kind == ONCPU_KIND_H3)
		h3_adapter_abandon(conn, r->stream);
}

static __always_inline void h3_adapter_conn_freed(u64 conn)
{
	h3_adapter_abandon_conn_request(conn);
	struct h3_conn_key ck = { .tgid = agent_ns_tgid(), .conn = conn };
	u64 epoch = bpf_ktime_get_ns();
	bpf_map_update_elem(&h3_conn_epoch, &ck, &epoch, BPF_ANY);
}

SEC("uprobe/nghttp3_submit_request")
int uprobe_nghttp3_submit_request(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	h3_adapter_mark_client((u64)PT_REGS_PARM1(ctx));
	struct h3_txn_record *rec =
		nghttp3_collect((u64)PT_REGS_PARM3(ctx), (u64)PT_REGS_PARM4(ctx));
	if (rec)
		h3_adapter_stash_request(rec, (u64)PT_REGS_PARM1(ctx),
					 (u64)PT_REGS_PARM2(ctx), 1);
	return 0;
}

SEC("uprobe/nghttp3_submit_response")
int uprobe_nghttp3_submit_response(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	struct h3_txn_record *rec =
		nghttp3_collect((u64)PT_REGS_PARM3(ctx), (u64)PT_REGS_PARM4(ctx));
	if (rec)
		h3_adapter_respond(rec, (u64)PT_REGS_PARM1(ctx),
				   (u64)PT_REGS_PARM2(ctx));
	return 0;
}

#define H3_CHUNK_EMITTED 0
#define H3_CHUNK_UNREADABLE 1
#define H3_CHUNK_LOST 2

#define H3_CHUNK_OUT(cap)							\
	do {									\
		struct h3_stream_chunk *r = bpf_ringbuf_reserve(&h3_stream_chunks, \
			__builtin_offsetof(struct h3_stream_chunk, data) + (cap), 0); \
		if (!r)								\
			return H3_CHUNK_LOST;					\
		barrier_var(n);							\
		if (n > (cap))							\
			n = (cap);						\
		if (n && bpf_probe_read_user(r->data, n, src) != 0) {		\
			bpf_ringbuf_discard(r, 0);				\
			return H3_CHUNK_UNREADABLE;				\
		}								\
		r->tgid = k->tgid;						\
		r->conn = k->conn;						\
		r->stream_id = k->stream_id;					\
		r->stream_len = stream_len;					\
		r->copied_len = n;						\
		r->offset = offset;						\
		r->flags = flags;						\
		bpf_ringbuf_submit(r, 0);					\
		return H3_CHUNK_EMITTED;					\
	} while (0)

static __always_inline int h3_chunk_emit(const struct h3_capture_key *k, u32 stream_len,
					 u32 offset, u32 flags, const void *src, u32 n)
{
	if (n <= 128)
		H3_CHUNK_OUT(128);
	H3_CHUNK_OUT(H3_CHUNK_DATA_MAX);
}

static __always_inline int h3_encoder_budget_take(const struct h3_capture_key *k, u64 n)
{
	u64 now = bpf_ktime_get_ns();
	struct h3_encoder_budget *b = bpf_map_lookup_elem(&h3_encoder_budget, k);
	if (!b || now - b->window_start > H3_ENCODER_BUDGET_WINDOW_NS) {
		struct h3_encoder_budget fresh = { .window_start = now, .bytes = n };
		bpf_map_update_elem(&h3_encoder_budget, k, &fresh, BPF_ANY);
		return n <= H3_ENCODER_BUDGET_BYTES;
	}
	if (b->bytes + n > H3_ENCODER_BUDGET_BYTES)
		return 0;
	b->bytes += n;
	return 1;
}

static __always_inline void h3_capture_stream_bytes(u64 conn, u64 stream_id,
						    u64 src, u64 srclen)
{
	if (!src || srclen == 0)
		return;
	struct h3_conn_key ck = { .tgid = agent_ns_tgid(), .conn = conn };
	u64 *epoch = bpf_map_lookup_elem(&h3_conn_epoch, &ck);
	struct h3_capture_key k = {
		.tgid = ck.tgid,
		.conn = conn,
		.stream_id = stream_id,
		.epoch = epoch ? *epoch : 0,
	};
	u32 state = 0;
	u32 *cp = bpf_map_lookup_elem(&h3_stream_captured, &k);
	if (cp)
		state = *cp;
	if (state & H3_CAPTURED_DROPPED)
		return;
	u32 captured = state & H3_CAPTURED_MASK;
	u8 uncapped = (state & H3_CAPTURED_UNCAPPED) != 0;
	if (captured == 0 && (stream_id & 0x2)) {
		u8 type = 0;
		if (bpf_probe_read_user(&type, 1, (void *)src) == 0 &&
		    type == H3_STREAM_TYPE_ENCODER)
			uncapped = 1;
	}
	if (!uncapped && captured >= H3_STREAM_CAPTURE_MAX)
		return;
	if (uncapped) {
		u64 want = srclen < (u64)H3_CHUNKS_PER_READ * H3_CHUNK_DATA_MAX ?
			   srclen : (u64)H3_CHUNKS_PER_READ * H3_CHUNK_DATA_MAX;
		if ((u64)captured + want > H3_CAPTURED_MASK || !h3_encoder_budget_take(&k, want)) {
			u32 stream_len = srclen < 0xffffffffULL ? (u32)srclen : 0xffffffffU;
			h3_chunk_emit(&k, stream_len, captured, 0, (void *)src, 0);
			state = captured | H3_CAPTURED_UNCAPPED | H3_CAPTURED_DROPPED;
			bpf_map_update_elem(&h3_stream_captured, &k, &state, BPF_ANY);
			return;
		}
	}
	u64 done = 0;
	for (int i = 0; i < H3_CHUNKS_PER_READ; i++) {
		if (done >= srclen)
			break;
		if (!uncapped && captured >= H3_STREAM_CAPTURE_MAX)
			break;
		u64 left = srclen - done;
		u32 n = nghttp3_clamp_len(left, H3_CHUNK_DATA_MAX);
		if (n == 0)
			break;
		u8 more = left > n && i + 1 < H3_CHUNKS_PER_READ &&
			  (uncapped || captured + n < H3_STREAM_CAPTURE_MAX);
		u32 stream_len = (left > n && !more) ? (u32)left : n;
		int rc = h3_chunk_emit(&k, stream_len, captured, 0, (void *)(src + done), n);
		captured += n;
		done += n;
		if (rc != H3_CHUNK_EMITTED)
			break;
	}
	state = (captured & H3_CAPTURED_MASK) | (uncapped ? H3_CAPTURED_UNCAPPED : 0);
	bpf_map_update_elem(&h3_stream_captured, &k, &state, BPF_ANY);
}

SEC("uprobe/nghttp3_read_stream")
int uprobe_nghttp3_read_stream(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 conn = (u64)PT_REGS_PARM1(ctx);
	u64 stream_id = (u64)PT_REGS_PARM2(ctx);
	h3_adapter_first_inbound(conn, stream_id);
	h3_capture_stream_bytes(conn, stream_id,
				(u64)PT_REGS_PARM3(ctx), (u64)PT_REGS_PARM4(ctx));
	return 0;
}

SEC("uprobe/nghttp3_conn_close_stream")
int uprobe_nghttp3_close_stream(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	h3_adapter_abandon((u64)PT_REGS_PARM1(ctx), (u64)PT_REGS_PARM2(ctx));
	return 0;
}

SEC("uprobe/nghttp3_conn_del")
int uprobe_nghttp3_conn_del(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 conn = (u64)PT_REGS_PARM1(ctx);
	if (!conn)
		return 0;
	h3_adapter_conn_freed(conn);
	struct h3_stream_chunk *c = bpf_ringbuf_reserve(&h3_stream_chunks,
		__builtin_offsetof(struct h3_stream_chunk, data), 0);
	if (!c)
		return 0;
	c->tgid = agent_ns_tgid();
	c->conn = conn;
	c->stream_id = 0;
	c->stream_len = 0;
	c->copied_len = 0;
	c->offset = 0;
	c->flags = H3_CHUNK_F_CONN_CLOSED;
	bpf_ringbuf_submit(c, 0);
	return 0;
}
