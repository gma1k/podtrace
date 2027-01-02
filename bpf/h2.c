// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "protocols.h"
#include "oncpu.h"


static __always_inline u32 h2_next_seq(u64 conn_id, u32 dir)
{
	struct h2_seq_key k = { .conn_id = conn_id, .dir = dir, ._pad = 0 };
	u64 *cur = bpf_map_lookup_elem(&h2_seq, &k);
	if (!cur) {
		u64 zero = 0;
		bpf_map_update_elem(&h2_seq, &k, &zero, BPF_NOEXIST);
		cur = bpf_map_lookup_elem(&h2_seq, &k);
		if (!cur)
			return 0;
	}

	u32 seq = (u32)*cur;
	__sync_fetch_and_add(cur, 1);
	return seq;
}

struct h2_raw_ctx {
	void *base;
	u64 conn_id;
	u64 cgroup_id;
	u64 ts;
	u32 avail;
	u32 pid;
	u32 dir;
	u8  transport;
};

static __always_inline int h2_preface_signal(void *base, u64 avail)
{
	u8 b[16];
	if (avail >= 16) {
		if (bpf_probe_read_user(b, 16, base) != 0)
			return 0;
		if (b[0] == 'P' && b[1] == 'R' && b[2] == 'I' && b[3] == ' ' &&
		    b[4] == '*' && b[5] == ' ' && b[6] == 'H' && b[7] == 'T' &&
		    b[8] == 'T' && b[9] == 'P' && b[10] == '/' && b[11] == '2' &&
		    b[12] == '.' && b[13] == '0' && b[14] == '\r' && b[15] == '\n')
			return 2;
		return 0;
	}
	if (avail >= 4) {
		if (bpf_probe_read_user(b, 4, base) != 0)
			return 0;
		if (b[0] == 'P' && b[1] == 'R' && b[2] == 'I' && b[3] == ' ')
			return 1;
	}
	return 0;
}

static __always_inline int h2_start_looks_h2(void *base, u64 avail)
{
	if (avail < HTTP2_FRAME_HDR)
		return 0;
	u8 fh[HTTP2_FRAME_HDR];
	if (bpf_probe_read_user(fh, sizeof(fh), base) != 0)
		return 0;
	if (fh[0] == 'P' && fh[1] == 'R' && fh[2] == 'I' && fh[3] == ' ')
		return 1;
	if (fh[0] >= 0x14 && fh[0] <= 0x17 && fh[1] == 0x03 && fh[2] <= 0x04)
		return 0;
	return h2_frame_header_valid(fh);
}

static __always_inline void h2_oncpu_frame(u64 conn, u32 dir, u8 type, u8 flags, u32 sid)
{
	if (sid == 0 || !oncpu_is_enabled() || oncpu_is_go_proc())
		return;
	u64 *opened = bpf_map_lookup_elem(&h2_server_conns, &conn);
	if (!opened)
		return;
	struct h2_stream_key k = {.conn = conn, .stream = sid};
	struct h2_stream_state *st = bpf_map_lookup_elem(&h2_streams, &k);
	if (st && st->start_ns < *opened) {
		bpf_map_delete_elem(&h2_streams, &k);
		st = NULL;
	}
	if (!st) {
		if (type != HTTP2_HEADERS || dir != H2_DIR_INGRESS)
			return;
		struct h2_stream_state fresh = {.start_ns = request_id_now()};
		bpf_map_update_elem(&h2_streams, &k, &fresh, BPF_NOEXIST);
		oncpu_begin_thread_request(ONCPU_KIND_H2, conn, sid, fresh.start_ns);
		return;
	}
	if (type == HTTP2_RST_STREAM) {
		bpf_map_delete_elem(&h2_streams, &k);
		return;
	}
	if (dir != H2_DIR_EGRESS || !(flags & HTTP2_FLAG_END_STREAM) ||
	    (type != HTTP2_HEADERS && type != HTTP2_DATA))
		return;
	u64 start = st->start_ns;
	u64 now = bpf_ktime_get_ns();
	oncpu_finish_thread_request(ONCPU_KIND_H2, conn, start, now > start ? now - start : 0);
	bpf_map_delete_elem(&h2_streams, &k);
}

static __always_inline void h2_mark_desync(struct h2_frame_state *fs, u64 conn, u32 dir)
{
	if (!fs->desync)
		h2_next_seq(conn, dir);
	fs->desync = 1;
	fs->remaining = 0;
	fs->hdr_have = 0;
	fs->pad = 0;
	fs->pad_len_pending = 0;
	fs->pre_skip = 0;
	fs->sliced = 0;
}

static __always_inline void h2_join_direction(struct h2_frame_state *fs, u64 conn, u32 dir)
{
	struct h2_seq_key k = { .conn_id = conn, .dir = dir, ._pad = 0 };
	if (bpf_map_lookup_elem(&h2_seq, &k))
		h2_mark_desync(fs, conn, dir);
	else
		fs->desync = 1;
}

static __always_inline void h2_desync(u64 conn, u32 dir)
{
	struct h2_seq_key fk = { .conn_id = conn, .dir = dir };
	struct h2_frame_state *fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
	if (fs)
		h2_mark_desync(fs, conn, dir);
}

static __always_inline int h2_preface_allowed(const struct h2_frame_state *fs)
{
	return h2_preface_allowed_state(fs->remaining, fs->hdr_have, fs->pad, fs->pad_len_pending,
					fs->desync, fs->preface_seen);
}

static __always_inline void h2_keep_partial(struct h2_frame_state *fs, const void *src,
					   u32 have, u32 n)
{
	if (n > HTTP2_FRAME_HDR)
		n = HTTP2_FRAME_HDR;
	bpf_probe_read_user(&fs->hdr_partial[have & 15], n, src);
}

static __always_inline int h2_emit_control(u64 conn, u64 cgroup_id, u8 flags, u8 kind)
{
	struct h2_hdr_record *r = bpf_ringbuf_reserve(&h2_hdr_events, sizeof(*r), 0);
	if (!r)
		return 0;
	__builtin_memset(r, 0, sizeof(*r));
	r->conn_id = conn;
	r->cgroup_id = cgroup_id;
	r->timestamp = bpf_ktime_get_ns();
	r->direction = H2_DIR_EGRESS;
	r->flags = flags;
	r->kind = kind;
	bpf_ringbuf_submit(r, 0);
	return 1;
}

static __always_inline void h2_emit_close(u64 conn)
{
	h2_emit_control(conn, 0, H2_HDR_FLAG_CLOSE, H2_HDR_KIND_HEADERS);
}

#define H2_FRAGMENT_OUT(cap)							\
	do {									\
		struct h2_hdr_record *r = bpf_ringbuf_reserve(&h2_hdr_events,	\
			sizeof(struct h2_hdr_record) + (cap), 0);		\
		if (!r)								\
			return;							\
		barrier_var(frag);						\
		if (frag > (cap))						\
			frag = (cap);						\
		if (bpf_probe_read_user((u8 *)(r + 1), frag, src) != 0) {	\
			bpf_ringbuf_discard(r, 0);				\
			return;							\
		}								\
		__builtin_memset(r, 0, sizeof(*r));				\
		r->conn_id = c->conn_id;					\
		r->timestamp = c->ts;						\
		r->cgroup_id = c->cgroup_id;					\
		r->pid = c->pid;						\
		r->seq = seq;							\
		r->stream_id = fs->stream_id;					\
		r->frag_len = (u16)frag;					\
		r->direction = (u8)c->dir;					\
		r->transport = c->transport;					\
		r->flags = flags;						\
		r->kind = fs->kind;						\
		fill_h2_record_peer_sk(r, fs->peer_sk);				\
		bpf_ringbuf_submit(r, 0);					\
		return;								\
	} while (0)

static __always_inline void h2_emit_fragment(struct h2_raw_ctx *c, struct h2_frame_state *fs, u32 seq,
					     const void *src, u32 frag, u8 flags)
{
	if (frag <= 128)
		H2_FRAGMENT_OUT(128);
	if (frag <= 256)
		H2_FRAGMENT_OUT(256);
	if (frag <= 512)
		H2_FRAGMENT_OUT(512);
	H2_FRAGMENT_OUT(H2_HDR_FRAG_MAX);
}

static const struct h2_hdr_budget h2_hdr_budget_zero = {};

static __always_inline u64 h2_hdr_charge(u64 cgroup_id, u32 n)
{
	u64 now = bpf_ktime_get_ns();
	struct h2_hdr_budget *b = bpf_map_lookup_elem(&h2_hdr_budgets, &cgroup_id);
	if (!b) {
		bpf_map_update_elem(&h2_hdr_budgets, &cgroup_id, &h2_hdr_budget_zero, BPF_ANY);
		b = bpf_map_lookup_elem(&h2_hdr_budgets, &cgroup_id);
		if (!b)
			return 0;
	}
	if (now - b->window_start > H2_HDR_CGROUP_WINDOW_NS) {
		b->window_start = now;
		b->bytes = n;
		return n;
	}
	__sync_fetch_and_add(&b->bytes, n);
	return b->bytes;
}

static __always_inline int h2_hdr_admit(struct h2_frame_state *fs, u64 cgroup_id, u32 frag)
{
	if (!h2_block_fits(fs->block_bytes, frag))
		return 0;
	fs->block_bytes += frag;
	return h2_cgroup_admits(h2_hdr_charge(cgroup_id, frag), H2_HDR_CGROUP_FAIR_BYTES,
				bpf_ringbuf_query(&h2_hdr_events, BPF_RB_AVAIL_DATA),
				H2_HDR_RING_PRESSURE_BYTES);
}

static __always_inline void h2_emit_skipped(struct h2_raw_ctx *c, u32 stream_id, u8 flags)
{
	u32 seq = h2_next_seq(c->conn_id, c->dir);
	struct h2_hdr_record *r = bpf_ringbuf_reserve(&h2_hdr_events, sizeof(*r), 0);
	if (!r)
		return;
	__builtin_memset(r, 0, sizeof(*r));
	r->conn_id = c->conn_id;
	r->timestamp = c->ts;
	r->cgroup_id = c->cgroup_id;
	r->pid = c->pid;
	r->seq = seq;
	r->stream_id = stream_id;
	r->direction = (u8)c->dir;
	r->transport = c->transport;
	r->flags = flags | H2_HDR_FLAG_SKIPPED | H2_HDR_FLAG_END_HEADERS;
	bpf_ringbuf_submit(r, 0);
}

__noinline int h2_frame_step(struct h2_raw_ctx *c)
{
	if (!c)
		return 1;
	struct h2_seq_key fk = { .conn_id = c->conn_id, .dir = c->dir };
	struct h2_frame_state *fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
	if (!fs)
		return 1;

	u32 off = fs->walk_off;
	if (off >= c->avail)
		return 1;

	if (fs->remaining == 0 && fs->pad > 0) {
		u32 avail_here = c->avail - off;
		u32 skip = avail_here < fs->pad ? avail_here : fs->pad;
		off += skip;
		fs->pad -= (u8)skip;
		fs->walk_off = off;
		return 0;
	}

	if (fs->remaining > 0 && fs->pad_len_pending) {
		u8 pb = 0;
		bpf_probe_read_user(&pb, 1, (u8 *)c->base + off);
		off += 1;
		fs->remaining -= 1;
		fs->pad_len_pending = 0;
		u32 pad = pb <= fs->remaining ? pb : fs->remaining;
		fs->remaining -= pad;
		fs->pad = (u8)pad;
		fs->walk_off = off;
		return 0;
	}

	if (fs->remaining > 0 && fs->pre_skip > 0) {
		u32 avail_here = c->avail - off;
		u32 skip = avail_here < fs->pre_skip ? avail_here : fs->pre_skip;
		if (skip > fs->remaining)
			skip = fs->remaining;
		off += skip;
		fs->remaining -= skip;
		fs->pre_skip -= (u8)skip;
		fs->walk_off = off;
		return 0;
	}

	if (fs->remaining > 0) {
		u32 avail_here = c->avail - off;
		u32 take = avail_here < fs->remaining ? avail_here : fs->remaining;
		u8 type = fs->type;
		if (h2_carries_header_block(type)) {
			u32 frag = take > H2_HDR_FRAG_MAX ? H2_HDR_FRAG_MAX : take;
			if (frag > 0) {
				u8 completes = (fs->remaining - frag) == 0;
				u8 ends_block = completes && (fs->flags & HTTP2_FLAG_END_HEADERS);
				u8 flags =
					(ends_block ? H2_HDR_FLAG_END_HEADERS : 0) |
					((type == HTTP2_CONTINUATION) ? H2_HDR_FLAG_CONTINUATION : 0) |
					(fs->sliced ? H2_HDR_FLAG_MID_FRAME : 0) | fs->role;
				fs->sliced = 1;
				if (!fs->skip_block && !h2_hdr_admit(fs, c->cgroup_id, frag))
					fs->skip_block = 1;
				if (!fs->skip_block) {
					u32 seq = h2_next_seq(c->conn_id, c->dir);
					h2_emit_fragment(c, fs, seq, (u8 *)c->base + off, frag, flags);
				} else if (ends_block) {
					h2_emit_skipped(c, fs->stream_id, flags);
					fs->skip_block = 0;
				}
			}
			off += frag;
			fs->remaining -= frag;
		} else {
			off += take;
			fs->remaining -= take;
		}
		fs->walk_off = off;
		return 0;
	}

	u8 fh[HTTP2_FRAME_HDR];
	if (fs->hdr_have > 0) {
		u32 have = fs->hdr_have;
		u32 avail_here = c->avail - off;
		u32 need = HTTP2_FRAME_HDR - have;
		if (have >= HTTP2_FRAME_HDR) {
			fs->walk_off = c->avail + 1;
			return 1;
		}
		if (avail_here < need) {
			h2_keep_partial(fs, (u8 *)c->base + off, have, avail_here);
			fs->hdr_have = (u8)(have + avail_here);
			fs->walk_off = c->avail;
			return 1;
		}
		h2_keep_partial(fs, (u8 *)c->base + off, have, need);
		__builtin_memcpy(fh, fs->hdr_partial, HTTP2_FRAME_HDR);
		off += need;
		fs->hdr_have = 0;
	} else {
		if (off + HTTP2_FRAME_HDR > c->avail) {
			u32 tail = c->avail - off;
			h2_keep_partial(fs, (u8 *)c->base + off, 0, tail);
			fs->hdr_have = (u8)tail;
			fs->walk_off = c->avail;
			return 1;
		}
		if (bpf_probe_read_user(fh, sizeof(fh), (u8 *)c->base + off) != 0) {
			fs->walk_off = c->avail + 1;
			return 1;
		}
		off += HTTP2_FRAME_HDR;
	}
	if (!h2_frame_header_plausible(fh)) {
		fs->walk_off = c->avail + 1;
		return 1;
	}
	u32 flen = ((u32)fh[0] << 16) | ((u32)fh[1] << 8) | (u32)fh[2];
	u8 type = fh[3];
	u8 flags = fh[4];
	u32 sid = (((u32)fh[5] << 24) | ((u32)fh[6] << 16) |
		   ((u32)fh[7] << 8) | (u32)fh[8]) & 0x7fffffff;
	h2_oncpu_frame(c->conn_id, c->dir, type, flags, sid);

	if (type == HTTP2_HEADERS || type == HTTP2_PUSH_PROMISE) {
		if (fs->skip_block)
			h2_emit_skipped(c, fs->stream_id, fs->role);
		fs->skip_block = 0;
		fs->block_bytes = 0;
		fs->kind = type == HTTP2_HEADERS ? H2_HDR_KIND_HEADERS : H2_HDR_KIND_PUSH_PROMISE;
	}
	fs->type = type;
	fs->flags = flags;
	fs->stream_id = sid;
	fs->remaining = flen;
	fs->sliced = 0;
	fs->pad = 0;
	fs->pad_len_pending = ((type == HTTP2_HEADERS || type == HTTP2_PUSH_PROMISE) &&
			       (flags & HTTP2_FLAG_PADDED)) ? 1 : 0;
	fs->pre_skip = h2_block_prefix_len(type, flags);
	if (h2_payload_consumed_with_header(type, flen, c->avail - off)) {
		off += flen;
		fs->remaining = 0;
	}
	fs->walk_off = off;
	return 0;
}

#define H2_MAX_FRAME_STEPS 8192
#define H2_FRAME_STEP_BATCH 128

__noinline int h2_frame_steps(struct h2_raw_ctx *c)
{
	if (!c)
		return 1;
	for (u32 i = 0; i < H2_FRAME_STEP_BATCH; i++) {
		if (h2_frame_step(c))
			return 1;
	}
	return 0;
}

static const struct h2_frame_state h2_frame_state_zero = {};

#define H2_WALK_EGRESS_UNSEEN    0x10000
#define H2_WALK_DIR(dirtx)       ((dirtx) & 0xff)
#define H2_WALK_TRANSPORT(dirtx) (((dirtx) >> 8) & 0xff)

static __always_inline int h2_carries_http1(u64 conn, u8 transport)
{
	struct http_req *req = bpf_map_lookup_elem(&http_reqs, &conn);
	return req && (transport == HTTP_TRANSPORT_H2C ||
		       bpf_ktime_get_ns() - req->touched_ns <= HTTP_REQ_STALE_NS);
}

static __noinline int h2_walk_prepare(void *base, u64 avail, u64 conn, u32 dirtx, u64 peer_sk)
{
	u32 dir = H2_WALK_DIR(dirtx);
	if (!base || avail == 0)
		return -1;

	int pfx = h2_preface_signal(base, avail);
	u8 *known = bpf_map_lookup_elem(&h2_conns, &conn);
	u8 was_known = known != NULL;
	u8 conn_state = known ? *known : H2_CONN_SEEN;
	u8 prior = known ? *known : 0;
	if (!known || (pfx && conn_state != H2_CONN_UPGRADED)) {
		if (!h2_adopt_allowed(pfx != 0, dir == H2_DIR_EGRESS,
				      !pfx && h2_start_looks_h2(base, avail),
				      h2_carries_http1(conn, H2_WALK_TRANSPORT(dirtx))))
			return -1;
		if (!known)
			bpf_map_update_elem(&h2_conns, &conn, &conn_state, BPF_ANY);
	} else if (!pfx && h2_awaits_preface(conn_state)) {
		return -1;
	} else if (conn_state == H2_CONN_UNCONFIRMED && dir == H2_DIR_EGRESS &&
		   h2_start_looks_h2(base, avail) &&
		   h2_emit_control(conn, bpf_get_current_cgroup_id(), 0, H2_HDR_KIND_CONFIRM)) {
		conn_state = H2_CONN_PEER_CLIENT;
		*known = conn_state;
	}

	struct h2_seq_key fk = { .conn_id = conn, .dir = dir };
	struct h2_frame_state *fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
	if (!fs) {
		bpf_map_update_elem(&h2_frame_state, &fk, &h2_frame_state_zero, BPF_ANY);
		fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
		if (!fs)
			return -1;
		if (was_known)
			h2_join_direction(fs, conn, dir);
	}

	u32 start = 0;
	if (pfx && h2_preface_allowed(fs)) {
		if (dir == H2_DIR_INGRESS) {
			u64 opened = bpf_ktime_get_ns() & ~0xffULL;
			bpf_map_update_elem(&h2_server_conns, &conn, &opened, BPF_ANY);
		}
		conn_state = h2_prefaced_state(prior, dir == H2_DIR_EGRESS, dirtx & H2_WALK_EGRESS_UNSEEN);
		bpf_map_update_elem(&h2_conns, &conn, &conn_state, BPF_ANY);
		fk.dir = H2_DIR_EGRESS;
		bpf_map_delete_elem(&h2_seq, &fk);
		bpf_map_delete_elem(&h2_frame_state, &fk);
		fk.dir = H2_DIR_INGRESS;
		bpf_map_delete_elem(&h2_seq, &fk);
		bpf_map_delete_elem(&h2_frame_state, &fk);
		fk.dir = dir;

		h2_emit_close(conn);

		bpf_map_update_elem(&h2_frame_state, &fk, &h2_frame_state_zero, BPF_ANY);
		fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
		if (!fs)
			return -1;

		if (avail < HTTP2_PREFACE_LEN) {
			fs->preface_seen = 1;
			fs->type = HTTP2_SETTINGS;
			fs->remaining = HTTP2_PREFACE_LEN - (u32)avail;
			return -1;
		}
		start = HTTP2_PREFACE_LEN;
	} else if (fs->desync) {
		if (pfx || !h2_start_looks_h2(base, avail))
			return -1;
		__builtin_memset(fs, 0, sizeof(*fs));
	}
	int side = h2_conn_side(conn_state, dir == H2_DIR_EGRESS);
	fs->preface_seen = 1;
	fs->walk_off = start;
	fs->peer_sk = peer_sk;
	fs->role = side == H2_SIDE_REQUEST ? H2_HDR_FLAG_REQUEST_SIDE :
		   side == H2_SIDE_RESPONSE ? H2_HDR_FLAG_RESPONSE_SIDE : 0;
	if (conn_state == H2_CONN_UNCONFIRMED)
		fs->role |= H2_HDR_FLAG_UNCONFIRMED;
	return 0;
}

static __noinline void h2_walk_finish(u64 conn, u32 dir, u32 avail)
{
	struct h2_seq_key fk = { .conn_id = conn, .dir = dir };
	struct h2_frame_state *fs = bpf_map_lookup_elem(&h2_frame_state, &fk);
	if (fs && fs->walk_off != avail)
		h2_mark_desync(fs, conn, dir);
}

__noinline int h2_walk_frames(u64 base_addr, u64 avail, u64 conn, u32 dirtx, u64 peer_sk)
{
	void *base = (void *)base_addr;
	u32 dir = H2_WALK_DIR(dirtx);
	if (h2_walk_prepare(base, avail, conn, dirtx, peer_sk) < 0)
		return 0;

	struct h2_raw_ctx c = {
		.base = base,
		.conn_id = conn,
		.cgroup_id = bpf_get_current_cgroup_id(),
		.ts = bpf_ktime_get_ns(),
		.avail = avail < 0xffffffffULL ? (u32)avail : 0xffffffffU,
		.pid = agent_ns_tgid(),
		.dir = dir,
		.transport = (u8)H2_WALK_TRANSPORT(dirtx),
	};
	for (u32 i = 0; i < H2_MAX_FRAME_STEPS / H2_FRAME_STEP_BATCH; i++) {
		if (h2_frame_steps(&c))
			break;
	}
	h2_walk_finish(conn, dir, c.avail);
	return 0;
}

static __always_inline void h2_emit_frames(void *base, u64 avail, u64 conn,
					   u32 dir, u8 transport, u64 peer_sk)
{
	h2_walk_frames((u64)base, avail, conn, (dir & 0xff) | ((u32)transport << 8), peer_sk);
}

static __always_inline void h2_forget_conn(u64 conn)
{
	struct h2_seq_key ke = { .conn_id = conn, .dir = H2_DIR_EGRESS };
	struct h2_seq_key ki = { .conn_id = conn, .dir = H2_DIR_INGRESS };
	bpf_map_delete_elem(&h2_seq, &ke);
	bpf_map_delete_elem(&h2_seq, &ki);
	bpf_map_delete_elem(&h2_frame_state, &ke);
	bpf_map_delete_elem(&h2_frame_state, &ki);
	bpf_map_delete_elem(&h2_conns, &conn);
	bpf_map_delete_elem(&h2_server_conns, &conn);
	h2_emit_close(conn);
}

#define H2_MAX_SEGS 8

static __always_inline void h2_emit_segment(void *base, u64 len, u64 conn, u32 dir, u8 transport)
{
	h2_emit_frames(base, len, conn, dir, transport, conn);
}

static __always_inline void h2_emit_message(struct h2_recv_info *info, u64 moved,
					    u32 dir, u8 transport)
{
	u64 conn = info->conn_id;
	u32 nr_segs = info->nr_segs;
	const struct iovec *iov = (const struct iovec *)info->iov;
	if (nr_segs < 2 || !iov) {
		h2_emit_frames((void *)info->base, moved, conn, dir, transport, conn);
		return;
	}
	u64 left = moved;
#pragma unroll
	for (u32 i = 0; i < H2_MAX_SEGS; i++) {
		if (i >= nr_segs || left == 0)
			return;
		struct iovec v;
		if (bpf_probe_read_kernel(&v, sizeof(v), &iov[i]) != 0)
			break;
		u64 take = v.iov_len < left ? v.iov_len : left;
		if (take > 0)
			h2_emit_segment(v.iov_base, take, conn, dir, transport);
		left -= take;
	}
	if (left > 0)
		h2_desync(conn, dir);
}

static __always_inline void h2_stash_message(struct pt_regs *ctx, void *map, u32 recv)
{
	struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
	u64 avail = 0;
	void *base = msghdr_user_base(msg, &avail);
	if (!base)
		return;

	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct h2_recv_info info = {
		.base = (u64)base,
		.conn_id = (u64)PT_REGS_PARM1(ctx),
	};
	u32 nr_segs = 0;
	const struct iovec *iov = msghdr_iovec(msg, &nr_segs);
	if (iov) {
		info.iov = (u64)iov;
		info.nr_segs = nr_segs;
	}
	if (recv)
		info.seq_known = tcp_copied_seq(info.conn_id, &info.copied_seq);
	bpf_map_update_elem(map, &key, &info, BPF_ANY);
}

static __always_inline int h2_take_message(void *map, struct h2_recv_info *out)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct h2_recv_info *info = bpf_map_lookup_elem(map, &key);
	if (!info)
		return 0;
	*out = *info;
	bpf_map_delete_elem(map, &key);
	return 1;
}

SEC("kprobe/tcp_sendmsg")
int kprobe_h2_tcp_sendmsg(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	h2_stash_message(ctx, &h2_send_base, 0);
	return 0;
}

static __always_inline int h2_tcp_sendmsg_return(void *ctx, long rc)
{
	struct h2_recv_info info;
	if (!h2_take_message(&h2_send_base, &info))
		return 0;
	s64 ret = (int)rc;
	if (ret <= 0)
		return 0;
	h2_emit_message(&info, (u64)ret, H2_DIR_EGRESS, HTTP_TRANSPORT_H2C);
	return 0;
}

SEC("kretprobe/tcp_sendmsg")
int kretprobe_h2_tcp_sendmsg(struct pt_regs *ctx)
{
	long rc = PT_REGS_RC(ctx);
	return h2_tcp_sendmsg_return(ctx, rc);
}

SEC("fexit/tcp_sendmsg")
int fexit_h2_tcp_sendmsg(u64 *ctx)
{
	u64 rc = 0;
	bpf_get_func_ret(ctx, &rc);
	return h2_tcp_sendmsg_return(ctx, (long)rc);
}

static __always_inline void h2_note_go_reader(u64 sk)
{
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs) || !grpc_go_process_known())
		return;
	u64 key = process_scoped_id(task_goroutine());
	if (!key || bpf_map_lookup_elem(&go_tls_read_args, &key))
		return;
	go_reader_note(key, sk);
}

SEC("kprobe/tcp_recvmsg")
int kprobe_h2_tcp_recvmsg(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	h2_stash_message(ctx, &h2_recv_base, 1);
	h2_note_go_reader((u64)PT_REGS_PARM1(ctx));
	return 0;
}

static __always_inline int h2_tcp_recvmsg_return(void *ctx, long rc)
{
	struct h2_recv_info info;
	if (!h2_take_message(&h2_recv_base, &info))
		return 0;
	s64 ret = (int)rc;
	if (ret <= 0)
		return 0;
	if (tcp_recv_was_peek(info.conn_id, info.seq_known, info.copied_seq))
		return 0;
	h2_emit_message(&info, (u64)ret, H2_DIR_INGRESS, HTTP_TRANSPORT_H2C);
	return 0;
}

SEC("kretprobe/tcp_recvmsg")
int kretprobe_h2_tcp_recvmsg(struct pt_regs *ctx)
{
	long rc = PT_REGS_RC(ctx);
	return h2_tcp_recvmsg_return(ctx, rc);
}

SEC("fexit/tcp_recvmsg")
int fexit_h2_tcp_recvmsg(u64 *ctx)
{
	u64 rc = 0;
	bpf_get_func_ret(ctx, &rc);
	return h2_tcp_recvmsg_return(ctx, (long)rc);
}

static __always_inline void rustls_forget_sk(u64 sk);

SEC("kprobe/tcp_close")
int kprobe_h2_tcp_close(struct pt_regs *ctx)
{
	u64 sk = (u64)PT_REGS_PARM1(ctx);
	bpf_map_delete_elem(&http_reqs, &sk);
	bpf_map_delete_elem(&http_pipelines, &sk);
	rustls_forget_sk(sk);
	if (http_should_trace() || bpf_map_lookup_elem(&h2_conns, &sk))
		h2_forget_conn(sk);
	u64 scoped = process_scoped_id(sk);
	bpf_map_delete_elem(&http_reqs, &scoped);
	bpf_map_delete_elem(&http_pipelines, &scoped);
	if (bpf_map_lookup_elem(&h2_conns, &scoped))
		h2_forget_conn(scoped);
	return 0;
}
