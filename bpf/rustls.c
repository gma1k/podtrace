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
#define RUSTLS_SUPPORTED 1
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define RUSTLS_SELF(ctx)      ((u64)(ctx)->regs[0])
#define RUSTLS_BUF(ctx)       ((void *)(ctx)->regs[1])
#define RUSTLS_LEN(ctx)       ((u64)(ctx)->regs[2])
#define RUSTLS_RET_OK(ctx)    ((ctx)->regs[0] == 0)
#define RUSTLS_RET_COUNT(ctx) ((u64)(ctx)->regs[1])
#define RUSTLS_SUPPORTED 1
#endif


#ifdef RUSTLS_SUPPORTED

#define RUSTLS_PEEK 8
#define RUSTLS_WRITE_STALE_NS 1000000000ULL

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

static __always_inline u64 rustls_plain_key(u64 reader)
{
	u64 plain = 0;
	if (!reader || bpf_probe_read_user(&plain, sizeof(plain), (void *)reader) != 0)
		return 0;
	if (plain < RUSTLS_USER_PTR_MIN || plain >= RUSTLS_USER_PTR_MAX || (plain & 7))
		return 0;
	return process_scoped_id(plain);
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

static __always_inline void rustls_dispatch(void *ctx, void *base, u64 len,
					    u64 sk, u32 dir)
{
	u64 conn = process_scoped_id(sk);
	if (!base || len == 0 || conn == 0)
		return;
	u64 peer = sk_is_ours(sk) ? sk : 0;
	if (oncpu_is_enabled())
		oncpu_note_thread_conn(conn);
	u8 peek[RUSTLS_PEEK] = {};
	u32 plen = len < sizeof(peek) ? (u32)len : sizeof(peek);
	if (bpf_probe_read_user(peek, plen, base) != 0)
		return;

	u8 transport = HTTP_TRANSPORT_TLS | (dir == H2_DIR_EGRESS ? 0 : HTTP_INBOUND);
	if (peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' &&
	    peek[4] == '/' && peek[5] == '1' && peek[6] == '.')
		http_emit_response(ctx, base, len, transport, conn, peer);
	else if (http_method_len(peek) > 0)
		http_emit_request(ctx, base, len, transport, conn, peer);
	else {
		http_peer_spoke(conn, dir == H2_DIR_EGRESS ? 0 : 1);
		h2_emit_frames(base, len, conn, dir, HTTP_TRANSPORT_H2_TLS, peer);
	}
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

static __always_inline void rustls_dispatch_write(void *ctx, u64 key, u64 sk)
{
	struct rustls_write_state *st = bpf_map_lookup_elem(&rustls_write_args, &key);
	if (!st || !st->len)
		return;
	u64 buf = st->buf;
	u64 len = st->len;
	u64 ts = st->ts;
	bpf_map_delete_elem(&rustls_write_args, &key);
	if (bpf_ktime_get_ns() - ts > RUSTLS_WRITE_STALE_NS)
		return;
	rustls_dispatch(ctx, (void *)buf, len, sk, H2_DIR_EGRESS);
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
	rustls_dispatch_write(ctx, key, sk);
	return 0;
}

SEC("uprobe/rustls_write")
int uprobe_rustls_write(struct pt_regs *ctx)
{
	if (!http_should_trace())
		return 0;
	u64 key = rustls_thread_key();
	rustls_dispatch_write(ctx, key, rustls_last_sk(H2_DIR_EGRESS));
	struct rustls_write_state st = { .buf = (u64)RUSTLS_BUF(ctx) };
	bpf_map_update_elem(&rustls_write_args, &key, &st, BPF_ANY);
	return 0;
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
		.conn = rustls_read_sk(key, rustls_plain_key(RUSTLS_SELF(ctx))),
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
	u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&rustls_last_read, &key, &now, BPF_ANY);

	if (!RUSTLS_RET_OK(ctx))
		return 0;
	u64 count = RUSTLS_RET_COUNT(ctx);
	if (count == 0 || count > MAX_TRANSFER_BYTES)
		return 0;
	rustls_dispatch(ctx, base, count, sk, H2_DIR_INGRESS);
	return 0;
}

#else

SEC("kprobe/tcp_sendmsg")
int kprobe_rustls_tcp_sendmsg(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_write")
int uprobe_rustls_write(struct pt_regs *ctx) { return 0; }

SEC("uretprobe/rustls_write")
int uretprobe_rustls_write(struct pt_regs *ctx) { return 0; }

SEC("uprobe/rustls_read")
int uprobe_rustls_read(struct pt_regs *ctx) { return 0; }

SEC("uretprobe/rustls_read")
int uretprobe_rustls_read(struct pt_regs *ctx) { return 0; }

#endif
