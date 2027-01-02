// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "protocols.h"


#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
#define RUSTLS_SELF(ctx)      ((u64)(ctx)->di)
#define RUSTLS_BUF(ctx)       ((void *)(ctx)->si)
#define RUSTLS_LEN(ctx)       ((u64)(ctx)->dx)
#define RUSTLS_RET_OK(ctx)    ((ctx)->ax == 0)
#define RUSTLS_RET_COUNT(ctx) ((u64)(ctx)->dx)
#define RUSTLS_CHUNK_SLOT(ctx)   ((u64)(ctx)->di)
#define RUSTLS_CHUNK_READER(ctx) ((u64)(ctx)->si)
#define RUSTLS_RET_IN_SLOT(ctx, slot) ((u64)(ctx)->ax == (slot))
#define RUSTLS_CONSUMED(ctx)  ((u64)(ctx)->si)
#define RUSTLS_SUPPORTED 1
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define RUSTLS_SELF(ctx)      ((u64)(ctx)->regs[0])
#define RUSTLS_BUF(ctx)       ((void *)(ctx)->regs[1])
#define RUSTLS_LEN(ctx)       ((u64)(ctx)->regs[2])
#define RUSTLS_RET_OK(ctx)    ((ctx)->regs[0] == 0)
#define RUSTLS_RET_COUNT(ctx) ((u64)(ctx)->regs[1])
#define RUSTLS_CHUNK_SLOT(ctx)   ((u64)(ctx)->regs[8])
#define RUSTLS_CHUNK_READER(ctx) ((u64)(ctx)->regs[0])
#define RUSTLS_RET_IN_SLOT(ctx, slot) ((slot) != 0)
#define RUSTLS_CONSUMED(ctx)  ((u64)(ctx)->regs[1])
#define RUSTLS_SUPPORTED 1
#endif


#ifdef RUSTLS_SUPPORTED

#define RUSTLS_PEEK 8
#define RUSTLS_WRITE_STALE_NS 1000000000ULL
#define RUSTLS_READ_EGRESS_UNSEEN 1

#define RUSTLS_USER_PTR_MIN 0x10000ULL
#define RUSTLS_USER_PTR_MAX 0x800000000000ULL

static __always_inline u64 rustls_last_sk(u32 dir)
{
	struct pair_key k = make_pair_key(dir == H2_DIR_EGRESS ? PAIR_TCP_SENDMSG : PAIR_TCP_RECVMSG);
	struct tcp_peer *p = fresh_tcp_peer(&k, bpf_ktime_get_ns());
	return p ? p->sk : 0;
}

static __always_inline u64 rustls_thread_key(void)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	return get_key(pid, tid);
}

static __always_inline u64 rustls_pointee_key(u64 owner)
{
	u64 pointee = 0;
	if (!owner || bpf_probe_read_user(&pointee, sizeof(pointee), (void *)owner) != 0)
		return 0;
	if (pointee < RUSTLS_USER_PTR_MIN || pointee >= RUSTLS_USER_PTR_MAX || (pointee & 7))
		return 0;
	return process_scoped_id(pointee);
}

static __always_inline u64 rustls_read_sk(u64 thread, u64 plain)
{
	struct pair_key k = make_pair_key(PAIR_TCP_RECVMSG);
	struct tcp_peer *p = fresh_tcp_peer(&k, bpf_ktime_get_ns());
	u64 *last = bpf_map_lookup_elem(&rustls_last_read, &thread);
	if (p && p->sk && (!last || p->stash_ns > *last)) {
		u64 sk = p->sk;
		if (plain)
			bpf_map_update_elem(&rustls_plain_conn, &plain, &sk, BPF_ANY);
		return sk;
	}
	if (plain) {
		u64 *bound = bpf_map_lookup_elem(&rustls_plain_conn, &plain);
		if (bound)
			return *bound;
	}
	return p ? p->sk : 0;
}

static __always_inline void rustls_read_ended(u64 thread)
{
	u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&rustls_last_read, &thread, &now, BPF_ANY);
}

static __always_inline u32 rustls_read_walk_flags(struct pt_regs *ctx)
{
	return bpf_get_attach_cookie(ctx) & RUSTLS_READ_EGRESS_UNSEEN ? H2_WALK_EGRESS_UNSEEN : 0;
}

static __always_inline u64 rustls_bound_sk(u64 sink)
{
	u64 *sk = bpf_map_lookup_elem(&rustls_sink_sk, &sink);
	if (!sk)
		return 0;
	u64 s = *sk;
	u64 *owner = bpf_map_lookup_elem(&rustls_sk_sink, &s);
	return owner && *owner == sink ? s : 0;
}

static __noinline u64 rustls_write_sk(u64 sink, u64 sk, u32 sending)
{
	u64 bound = rustls_bound_sk(sink);
	if (bound && bound == sk)
		return sk;
	u64 *owner = bpf_map_lookup_elem(&rustls_sk_sink, &sk);
	u8 foreign = owner && *owner != sink;
	if (!sending)
		return bound ? bound : foreign ? 0 : sk;
	if (bound && foreign)
		return bound;
	if (sink) {
		bpf_map_update_elem(&rustls_sink_sk, &sink, &sk, BPF_ANY);
		bpf_map_update_elem(&rustls_sk_sink, &sk, &sink, BPF_ANY);
	}
	return sk;
}

static __always_inline void rustls_forget_sk(u64 sk)
{
	u64 *owner = bpf_map_lookup_elem(&rustls_sk_sink, &sk);
	if (!owner)
		return;
	u64 sink = *owner;
	u64 *bound = bpf_map_lookup_elem(&rustls_sink_sk, &sink);
	if (bound && *bound == sk)
		bpf_map_delete_elem(&rustls_sink_sk, &sink);
	bpf_map_delete_elem(&rustls_sk_sink, &sk);
}

static __always_inline int rustls_dispatch(void *ctx, void *base, u64 len,
					   u64 sk, u32 dir, u32 walk_flags)
{
	u64 conn = process_scoped_id(sk);
	if (!base || len == 0 || conn == 0)
		return 0;
	u64 peer = sk_is_ours(sk) ? sk : 0;
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(conn);
	u8 peek[RUSTLS_PEEK] = {};
	u32 plen = len < sizeof(peek) ? (u32)len : sizeof(peek);
	if (bpf_probe_read_user(peek, plen, base) != 0)
		return 0;

	u8 transport = HTTP_TRANSPORT_TLS | (dir == H2_DIR_EGRESS ? 0 : HTTP_INBOUND);
	if (peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' &&
	    peek[4] == '/' && peek[5] == '1' && peek[6] == '.')
		http_emit_response(ctx, base, len, transport, conn, peer);
	else if (http_method_len(peek) > 0)
		http_emit_request(ctx, base, len, transport, conn, peer);
	else {
		http_peer_spoke(conn, dir == H2_DIR_EGRESS ? 0 : 1);
		h2_walk_frames((u64)base, len, conn, dir | ((u32)HTTP_TRANSPORT_H2_TLS << 8) | walk_flags, peer);
		return 1;
	}
	return 0;
}

static __always_inline void rustls_dispatch_segments(void *ctx, struct rustls_write_state *st, u64 sk)
{
	u8 started = 0;
	st->conn = process_scoped_id(sk);
	st->peer = sk_is_ours(sk) ? sk : 0;
#pragma unroll
	for (u32 i = 0; i < RUSTLS_WRITE_SEGS; i++) {
		if (i >= st->segs || st->len == 0)
			return;
		u64 base = st->seg[i].base;
		u64 take = st->seg[i].len < st->len ? st->seg[i].len : st->len;
		if (take == 0)
			continue;
		st->len -= take;
		if (started) {
			h2_walk_frames(base, take, st->conn, H2_DIR_EGRESS | ((u32)HTTP_TRANSPORT_H2_TLS << 8),
				       st->peer);
			continue;
		}
		if (!rustls_dispatch(ctx, (void *)base, take, sk, H2_DIR_EGRESS, 0))
			return;
		started = 1;
	}
	if (st->len > 0)
		h2_desync(st->conn, H2_DIR_EGRESS);
}

static __always_inline int rustls_send_is_tls_record(struct msghdr *msg)
{
	u64 avail = 0;
	void *base = msghdr_user_base(msg, &avail);
	u8 hdr[3] = {};
	if (!base || avail < sizeof(hdr) || bpf_probe_read_user(hdr, sizeof(hdr), base) != 0)
		return 1;
	return hdr[0] >= 0x14 && hdr[0] <= 0x18 && hdr[1] == 0x03 && hdr[2] <= 0x04;
}

static __always_inline void rustls_dispatch_write(void *ctx, u64 key, u64 sk, u32 sending)
{
	struct rustls_write_state *st = bpf_map_lookup_elem(&rustls_write_args, &key);
	if (!st || !st->len)
		return;
	if (bpf_ktime_get_ns() - st->ts <= RUSTLS_WRITE_STALE_NS)
		sk = rustls_write_sk(st->sink, sk, sending);
	else
		sk = 0;
	if (sk)
		rustls_dispatch_segments(ctx, st, sk);
	bpf_map_delete_elem(&rustls_write_args, &key);
}

static const struct rustls_write_state rustls_write_state_zero = {};

static __always_inline int rustls_write_begin(struct pt_regs *ctx, u32 vectored)
{
	if (!http_should_trace())
		return 0;
	u64 key = rustls_thread_key();
	rustls_dispatch_write(ctx, key, rustls_last_sk(H2_DIR_EGRESS), 0);
	bpf_map_update_elem(&rustls_write_args, &key, &rustls_write_state_zero, BPF_ANY);
	struct rustls_write_state *st = bpf_map_lookup_elem(&rustls_write_args, &key);
	if (!st)
		return 0;
	st->sink = rustls_pointee_key(RUSTLS_SELF(ctx));
	if (!vectored) {
		st->segs = 1;
		st->seg[0].base = (u64)RUSTLS_BUF(ctx);
		st->seg[0].len = MAX_TRANSFER_BYTES;
		return 0;
	}
	u64 segs = RUSTLS_LEN(ctx);
	st->segs = segs < RUSTLS_WRITE_SEGS ? (u32)segs : RUSTLS_WRITE_SEGS;
	u64 slices = (u64)RUSTLS_BUF(ctx);
#pragma unroll
	for (u32 i = 0; i < RUSTLS_WRITE_SEGS; i++) {
		if (i >= segs)
			break;
		if (bpf_probe_read_user(&st->seg[i], sizeof(st->seg[i]),
					(void *)(slices + i * sizeof(st->seg[i]))) != 0) {
			st->segs = i;
			break;
		}
	}
	return 0;
}

SEC("kprobe/tcp_sendmsg")
int kprobe_rustls_tcp_sendmsg(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 sk = (u64)PT_REGS_PARM1(ctx);
	if (!sk)
		return 0;
	u64 key = rustls_thread_key();
	struct rustls_write_state *st = bpf_map_lookup_elem(&rustls_write_args, &key);
	if (!st || !st->len)
		return 0;
	if (!rustls_send_is_tls_record((struct msghdr *)PT_REGS_PARM2(ctx)))
		return 0;
	rustls_dispatch_write(ctx, key, sk, 1);
	return 0;
}

SEC("uprobe/rustls_write")
int uprobe_rustls_write(struct pt_regs *ctx)
{
	return rustls_write_begin(ctx, 0);
}

SEC("uprobe/rustls_write_vectored")
int uprobe_rustls_write_vectored(struct pt_regs *ctx)
{
	return rustls_write_begin(ctx, 1);
}

SEC("uretprobe/rustls_write")
int uretprobe_rustls_write(struct pt_regs *ctx)
{
	u64 key = rustls_thread_key();
	struct rustls_write_state *st = bpf_map_lookup_elem(&rustls_write_args, &key);
	if (!st || st->len)
		return 0;
	u64 count = RUSTLS_RET_COUNT(ctx);
	if (!RUSTLS_RET_OK(ctx) || count == 0 || count > MAX_TRANSFER_BYTES) {
		bpf_map_delete_elem(&rustls_write_args, &key);
		return 0;
	}
	st->len = count;
	st->ts = bpf_ktime_get_ns();
	return 0;
}

SEC("uprobe/rustls_read")
int uprobe_rustls_read(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 key = rustls_thread_key();
	struct ssl_read_state st = {
		.buf = (u64)RUSTLS_BUF(ctx),
		.conn = rustls_read_sk(key, rustls_pointee_key(RUSTLS_SELF(ctx))),
	};
	bpf_map_update_elem(&rustls_read_args, &key, &st, BPF_ANY);
	return 0;
}

SEC("uretprobe/rustls_read")
int uretprobe_rustls_read(struct pt_regs *ctx)
{
	u64 key = rustls_thread_key();
	struct ssl_read_state *st = bpf_map_lookup_elem(&rustls_read_args, &key);
	if (!st)
		return 0;
	void *base = (void *)st->buf;
	u64 sk = st->conn;
	bpf_map_delete_elem(&rustls_read_args, &key);
	rustls_read_ended(key);

	if (!RUSTLS_RET_OK(ctx))
		return 0;
	u64 count = RUSTLS_RET_COUNT(ctx);
	if (count == 0 || count > MAX_TRANSFER_BYTES)
		return 0;
	rustls_dispatch(ctx, base, count, sk, H2_DIR_INGRESS, rustls_read_walk_flags(ctx));
	return 0;
}

SEC("uprobe/rustls_first_chunk")
int uprobe_rustls_first_chunk(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 key = rustls_thread_key();
	u64 plain = rustls_pointee_key(RUSTLS_CHUNK_READER(ctx));
	struct rustls_chunk_state st = {
		.slot = RUSTLS_CHUNK_SLOT(ctx),
		.plain = plain,
		.sk = rustls_read_sk(key, plain),
	};
	bpf_map_update_elem(&rustls_chunk_args, &key, &st, BPF_ANY);
	return 0;
}

SEC("uretprobe/rustls_first_chunk")
int uretprobe_rustls_first_chunk(struct pt_regs *ctx)
{
	u64 key = rustls_thread_key();
	struct rustls_chunk_state *st = bpf_map_lookup_elem(&rustls_chunk_args, &key);
	if (!st)
		return 0;
	rustls_read_ended(key);
	struct rustls_io_slice chunk = {};
	if (!RUSTLS_RET_IN_SLOT(ctx, st->slot) ||
	    bpf_probe_read_user(&chunk, sizeof(chunk), (void *)st->slot) != 0 ||
	    chunk.base < RUSTLS_USER_PTR_MIN || chunk.base >= RUSTLS_USER_PTR_MAX ||
	    chunk.len == 0 || chunk.len > MAX_TRANSFER_BYTES) {
		bpf_map_delete_elem(&rustls_chunk_args, &key);
		return 0;
	}
	st->base = chunk.base;
	st->len = chunk.len;
	return 0;
}

SEC("uprobe/rustls_consume")
int uprobe_rustls_consume(struct pt_regs *ctx)
{
	u64 key = rustls_thread_key();
	struct rustls_chunk_state *st = bpf_map_lookup_elem(&rustls_chunk_args, &key);
	u64 count = RUSTLS_CONSUMED(ctx);
	if (!st || !st->plain || count == 0 || count > st->len ||
	    st->plain != rustls_pointee_key(RUSTLS_SELF(ctx)))
		return 0;
	u64 base = st->base;
	u64 sk = st->sk;
	st->base += count;
	st->len -= count;
	rustls_dispatch(ctx, (void *)base, count, sk, H2_DIR_INGRESS, rustls_read_walk_flags(ctx));
	return 0;
}

#else

static __always_inline void rustls_forget_sk(u64 sk) {}

SEC("kprobe/tcp_sendmsg")
int kprobe_rustls_tcp_sendmsg(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_write")
int uprobe_rustls_write(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_write_vectored")
int uprobe_rustls_write_vectored(struct pt_regs *ctx) { return 0; }

SEC("uretprobe/rustls_write")
int uretprobe_rustls_write(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_read")
int uprobe_rustls_read(struct pt_regs *ctx) { return 0; }

SEC("uretprobe/rustls_read")
int uretprobe_rustls_read(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_first_chunk")
int uprobe_rustls_first_chunk(struct pt_regs *ctx) { return 0; }

SEC("uretprobe/rustls_first_chunk")
int uretprobe_rustls_first_chunk(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_consume")
int uprobe_rustls_consume(struct pt_regs *ctx) { return 0; }

#endif
