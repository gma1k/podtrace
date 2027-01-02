// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_HELPERS_H
#define PODTRACE_HELPERS_H

#include "common.h"
#include "maps.h"

#define PIDNS_MAX_LEVELS 8

static __always_inline u32 task_ns_tgid_inline(struct task_struct *task, u32 fallback)
{
	u32 init_tgid = fallback;
	u32 zero = 0;
	struct pidns_info *want = bpf_map_lookup_elem(&pidns_ref, &zero);
	if (!want || !want->ino)
		return init_tgid;

	if (!task)
		return 0;
	struct pid *tpid = BPF_CORE_READ(task, group_leader, thread_pid);
	if (!tpid)
		return 0;
	u32 level = BPF_CORE_READ(tpid, level);

#pragma unroll
	for (int i = 0; i < PIDNS_MAX_LEVELS; i++) {
		if ((u32)i > level)
			break;
		struct upid up;
		if (BPF_CORE_READ_INTO(&up, tpid, numbers[i]) != 0)
			break;
		if (up.ns && BPF_CORE_READ(up.ns, ns.inum) == (u32)want->ino)
			return (u32)up.nr;
	}
	return 0;
}

static __noinline u32 task_ns_tgid(struct task_struct *task, u32 fallback)
{
	return task_ns_tgid_inline(task, fallback);
}

static __always_inline u32 agent_ns_tgid_inline(void)
{
	return task_ns_tgid_inline((struct task_struct *)bpf_get_current_task(),
				   bpf_get_current_pid_tgid() >> 32);
}

static __always_inline u32 agent_ns_tgid(void)
{
	return task_ns_tgid((struct task_struct *)bpf_get_current_task(),
			    bpf_get_current_pid_tgid() >> 32);
}

static inline u64 get_key(u32 pid, u32 tid) {
	return ((u64)pid << 32) | tid;
}

static __always_inline u64 mix64(u64 h)
{
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	return h;
}

static __always_inline u64 process_scoped_id(u64 ptr)
{
	if (!ptr)
		return 0;
	u64 tgid = bpf_get_current_pid_tgid() >> 32;
	u64 h = mix64(ptr ^ (tgid * 0x9e3779b97f4a7c15ULL));
	return h ? h : 1;
}

static __always_inline u64 task_goroutine(void)
{
	struct pt_regs *user = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
	if (!user)
		return 0;
#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
	return BPF_CORE_READ(user, r14);
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
	return BPF_CORE_READ(user, regs[28]);
#else
	return 0;
#endif
}

static __always_inline int grpc_go_process_known(void)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	return bpf_map_lookup_elem(&grpc_go_procs, &tgid) != NULL;
}

static __always_inline void go_reader_note(u64 goroutine, u64 conn)
{
	if (!goroutine || !conn)
		return;
	u64 *known = bpf_map_lookup_elem(&go_reader_conns, &goroutine);
	if (known && *known == conn)
		return;
	bpf_map_update_elem(&go_reader_conns, &goroutine, &conn, BPF_ANY);
}

static inline struct pair_key make_pair_key(u32 pair) {
	struct pair_key k = {};
	k.pid_tgid = bpf_get_current_pid_tgid();
	k.pair = pair;
	return k;
}

#define TCP_PEER_MAX_AGE_NS (5ULL * 1000ULL * 1000ULL * 1000ULL)

static inline struct tcp_peer *fresh_tcp_peer(struct pair_key *k, u64 now) {
	struct tcp_peer *p = bpf_map_lookup_elem(&tcp_peer_stash, k);
	if (p && now >= p->stash_ns && now - p->stash_ns < TCP_PEER_MAX_AGE_NS)
		return p;
	return NULL;
}

static inline struct tcp_peer *lookup_tcp_peer(u32 prefer_pair) {
	u64 now = bpf_ktime_get_ns();
	struct pair_key k = {};
	k.pid_tgid = bpf_get_current_pid_tgid();
	k.pair = prefer_pair;
	struct tcp_peer *p = fresh_tcp_peer(&k, now);
	if (p)
		return p;
	if (prefer_pair == PAIR_UDP_SENDMSG || prefer_pair == PAIR_UDP_RECVMSG ||
	    prefer_pair == PAIR_UDPV6_SENDMSG)
		return NULL;
	k.pair = (prefer_pair == PAIR_TCP_SENDMSG) ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG;
	return fresh_tcp_peer(&k, now);
}

static __always_inline void event_set_peer(struct event *e, const struct tcp_peer *p) {
	e->peer_family = (u8)p->family;
	e->peer_sport = p->sport;
	e->peer_dport = p->dport;
	e->peer_saddr = p->saddr;
	e->peer_daddr = p->daddr;
	__builtin_memcpy(e->peer_saddr6, p->saddr6, 16);
	__builtin_memcpy(e->peer_daddr6, p->daddr6, 16);
}

static inline void fill_event_peer_exact(struct event *e, u32 pair) {
	struct pair_key k = make_pair_key(pair);
	struct tcp_peer *p = fresh_tcp_peer(&k, bpf_ktime_get_ns());
	if (p)
		event_set_peer(e, p);
}

static inline void fill_event_peer_pref(struct event *e, u32 prefer_pair) {
	struct tcp_peer *p = lookup_tcp_peer(prefer_pair);
	if (p)
		event_set_peer(e, p);
}

#define SET_PEER_FROM_SK(dst, skaddr)							\
	do {										\
		struct sock *__sk = (struct sock *)(skaddr);				\
		if (!__sk)								\
			break;								\
		u16 __dport = BPF_CORE_READ(__sk, __sk_common.skc_dport);		\
		u16 __family = BPF_CORE_READ(__sk, __sk_common.skc_family);		\
		if (!__dport || (__family != AF_INET && __family != AF_INET6))		\
			break;								\
		(dst)->peer_family = (u8)__family;					\
		(dst)->peer_dport = __builtin_bswap16(__dport);				\
		(dst)->peer_sport = BPF_CORE_READ(__sk, __sk_common.skc_num);		\
		if (__family == AF_INET) {						\
			(dst)->peer_daddr = __builtin_bswap32(				\
				BPF_CORE_READ(__sk, __sk_common.skc_daddr));		\
			(dst)->peer_saddr = __builtin_bswap32(				\
				BPF_CORE_READ(__sk, __sk_common.skc_rcv_saddr));	\
		} else {								\
			BPF_CORE_READ_INTO(&(dst)->peer_daddr6, __sk,			\
				__sk_common.skc_v6_daddr.in6_u.u6_addr8);		\
			BPF_CORE_READ_INTO(&(dst)->peer_saddr6, __sk,			\
				__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);		\
		}									\
	} while (0)

static __always_inline void fill_event_peer_sk(struct event *e, u64 sk) {
	SET_PEER_FROM_SK(e, sk);
}

static __always_inline void fill_h2_record_peer_sk(struct h2_hdr_record *rec, u64 sk) {
	SET_PEER_FROM_SK(rec, sk);
}

struct sock_cgroup_data___old {
	u64 val;
} __attribute__((preserve_access_index));

static __always_inline u64 sk_cgroup_id(u64 skaddr)
{
	if (!skaddr)
		return 0;
	struct sock *sk = (struct sock *)skaddr;
	struct cgroup *cg = NULL;
	if (bpf_core_field_exists(struct sock_cgroup_data, cgroup)) {
		cg = BPF_CORE_READ(sk, sk_cgrp_data.cgroup);
	} else {
		struct sock_cgroup_data___old *d =
			(struct sock_cgroup_data___old *)&sk->sk_cgrp_data;
		u64 val = BPF_CORE_READ(d, val);
		if (val & 1)
			return 0;
		cg = (struct cgroup *)val;
	}
	if (!cg)
		return 0;
	return BPF_CORE_READ(cg, kn, id);
}

static __noinline int sk_is_ours(u64 skaddr)
{
	if (!skaddr)
		return 0;
	u64 mine = bpf_get_current_cgroup_id();
	struct sk_owner *o = bpf_map_lookup_elem(&sk_owner, &skaddr);
	if (o && o->cgroup_id == mine)
		return 1;
	return sk_cgroup_id(skaddr) == mine;
}

static __always_inline u64 tls_peer_sk(u64 conn, u8 inbound, u64 since_ns) {
	u32 pair = inbound ? PAIR_TCP_RECVMSG : PAIR_TCP_SENDMSG;
	struct pair_key k = make_pair_key(pair);
	struct tcp_peer *p = fresh_tcp_peer(&k, bpf_ktime_get_ns());
	if (p && p->sk && since_ns && p->stash_ns >= since_ns) {
		u64 sk = p->sk;
		if (conn)
			bpf_map_update_elem(&tls_conn_sk, &conn, &sk, BPF_ANY);
		return sk;
	}
	if (conn) {
		u64 *bound = bpf_map_lookup_elem(&tls_conn_sk, &conn);
		if (bound) {
			u64 sk = *bound;
			if (sk_is_ours(sk))
				return sk;
			bpf_map_delete_elem(&tls_conn_sk, &conn);
		}
	}
	p = lookup_tcp_peer(pair);
	u64 guess = p ? p->sk : 0;
	return sk_is_ours(guess) ? guess : 0;
}

static __always_inline void tls_bind_handshake_sk(u64 conn, u64 since_ns) {
	if (!conn || !since_ns)
		return;
	u64 now = bpf_ktime_get_ns();
	struct pair_key k = make_pair_key(PAIR_TCP_RECVMSG);
	struct tcp_peer *p = fresh_tcp_peer(&k, now);
	u64 sk = 0;
	u64 at = since_ns;
	if (p && p->sk && p->stash_ns >= at) {
		sk = p->sk;
		at = p->stash_ns;
	}
	k.pair = PAIR_TCP_SENDMSG;
	p = fresh_tcp_peer(&k, now);
	if (p && p->sk && p->stash_ns >= at)
		sk = p->sk;
	if (sk)
		bpf_map_update_elem(&tls_conn_sk, &conn, &sk, BPF_ANY);
}

static inline void record_start_time(const struct pair_key *key) {
	u64 ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start_times, key, &ts, BPF_ANY);
}

#define GO_URL_PATH_OFF 56

struct go_string {
	u64 ptr;
	u64 len;
};

static __always_inline u64 request_id_now(void) {
	return (bpf_ktime_get_ns() & ~0xFFULL) | (bpf_get_smp_processor_id() & 0xFF);
}

static __always_inline u64 transfer_bytes(s64 ret) {
	return ret > 0 && (u64)ret <= MAX_TRANSFER_BYTES ? (u64)ret : 0;
}

static inline u64 calc_latency(u64 start) {
	u64 now = bpf_ktime_get_ns();
	return now > start ? now - start : 0;
}

static __attribute__((noinline)) u32 append_dec(char *buf, u32 idx, u32 max_idx, u32 val) {
	u32 divisor = 10000;
	int started = 0;
	for (int i = 0; i < 5; i++) {
		u32 digit = (val / divisor) % 10;
		if (digit != 0 || started || i == 4) {
			if (idx < max_idx) buf[idx++] = '0' + digit;
			started = 1;
		}
		if (divisor > 1)
			divisor /= 10;
	}
	return idx;
}

static inline void format_ip_port(u32 ip, u16 port, char *buf) {
	u8 a = (ip >> 24) & 0xFF;
	u8 b = (ip >> 16) & 0xFF;
	u8 c = (ip >> 8) & 0xFF;
	u8 d = ip & 0xFF;
	u32 idx = 0;
	u32 max_idx = MAX_STRING_LEN - 1;

	idx = append_dec(buf, idx, max_idx, a);
	if (idx < max_idx) buf[idx++] = '.';
	idx = append_dec(buf, idx, max_idx, b);
	if (idx < max_idx) buf[idx++] = '.';
	idx = append_dec(buf, idx, max_idx, c);
	if (idx < max_idx) buf[idx++] = '.';
	idx = append_dec(buf, idx, max_idx, d);
	if (idx < max_idx) buf[idx++] = ':';
	idx = append_dec(buf, idx, max_idx, port);
	buf[idx < MAX_STRING_LEN ? idx : max_idx] = '\0';
}

static __always_inline int ipv6_is_v4_mapped(const u8 *a)
{
	u8 zeros = 0;
	for (int i = 0; i < 10; i++)
		zeros |= a[i];
	return zeros == 0 && a[10] == 0xff && a[11] == 0xff;
}

static inline void format_ipv6_port(const u8 *ipv6, u16 port, char *buf) {
	u16 p = port;
	u32 idx = 0;
	u32 max_idx = MAX_STRING_LEN - 1;
	u32 port_start_limit = MAX_STRING_LEN - 6;
	
	for (int i = 0; i < 8 && idx < port_start_limit; i++) {
		if (i > 0 && idx < max_idx) {
			buf[idx++] = ':';
		}
		if (idx >= max_idx) break;
		u16 seg = (ipv6[i*2] << 8) | ipv6[i*2 + 1];
		u8 d1 = (seg >> 12) & 0xF;
		u8 d2 = (seg >> 8) & 0xF;
		u8 d3 = (seg >> 4) & 0xF;
		u8 d4 = seg & 0xF;
		
		if (d1 > 0 && idx < max_idx) {
			buf[idx++] = d1 < 10 ? '0' + d1 : 'a' + (d1 - 10);
		}
		if (idx < max_idx) buf[idx++] = d2 < 10 ? '0' + d2 : 'a' + (d2 - 10);
		if (idx < max_idx) buf[idx++] = d3 < 10 ? '0' + d3 : 'a' + (d3 - 10);
		if (idx < max_idx) buf[idx++] = d4 < 10 ? '0' + d4 : 'a' + (d4 - 10);
	}
	
	if (idx < port_start_limit) {
		if (idx < max_idx) buf[idx++] = ':';
		idx = append_dec(buf, idx, max_idx, p);
	}
	buf[idx < MAX_STRING_LEN ? idx : max_idx] = '\0';
}

static inline u64 build_stack_key(u32 pid, u32 tid, u64 timestamp) {
	u64 h = (((u64)pid << 32) | tid) ^ timestamp;
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	return h;
}

static __always_inline int event_buf_owned(struct event *e) {
	asm volatile("" ::: "memory");
	return ((struct event_slot *)e)->owner == bpf_get_current_pid_tgid();
}

static __always_inline int event_buf_intact(struct event *e) {
	if (event_buf_owned(e))
		return 1;
	((struct event_slot *)e)->races += 1;
	return 0;
}

static __always_inline void scratch_claim(u32 slot) {
	u64 *owner = bpf_map_lookup_elem(&scratch_owner, &slot);
	if (owner)
		*owner = bpf_get_current_pid_tgid();
	asm volatile("" ::: "memory");
}

static __always_inline int scratch_held(u32 slot) {
	asm volatile("" ::: "memory");
	u64 *owner = bpf_map_lookup_elem(&scratch_owner, &slot);
	return owner && *owner == bpf_get_current_pid_tgid();
}

static const u32 events_ring_drop_key = 0;

static __always_inline void events_ring_drop_inc(void) {
	u64 *count = bpf_map_lookup_elem(&events_ring_drops, &events_ring_drop_key);
	if (count)
		*count += 1;
}

static __always_inline long emit_event(struct event *e) {
	struct event *rec = bpf_ringbuf_reserve(&events, sizeof(*rec), 0);
	if (!rec) {
		events_ring_drop_inc();
		return -1;
	}
	if (bpf_probe_read_kernel(rec, sizeof(*rec), e) != 0 || !event_buf_intact(e)) {
		bpf_ringbuf_discard(rec, 0);
		return -1;
	}
	bpf_ringbuf_submit(rec, 0);
	return 0;
}

static __always_inline struct event *event_buf_slot(u32 slot) {
	struct event_slot *s = bpf_map_lookup_elem(&event_buf, &slot);
	if (!s)
		return NULL;
	s->owner = bpf_get_current_pid_tgid();
	asm volatile("" ::: "memory");
	struct event *e = &s->e;
	__builtin_memset(e, 0, sizeof(*e));
	e->cgroup_id = bpf_get_current_cgroup_id();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	struct task_struct *__task = (struct task_struct *)bpf_get_current_task();
	if (__task) {
		e->net_ns_id = BPF_CORE_READ(__task, nsproxy, net_ns, ns.inum);
	}
	return e;
}

static __always_inline struct event *get_event_buf_unfiltered(void) {
	return event_buf_slot(EVENT_BUF_TASK);
}

static __always_inline int cgroup_targeted(u64 cgid) {
	return bpf_map_lookup_elem(&target_cgroup_ids, &cgid) != NULL ||
	       bpf_map_lookup_elem(&inherited_cgroup_ids, &cgid) != NULL;
}

static inline int cgroup_allows(u64 cgid) {
	u32 zero = 0;
	u32 *enabled = bpf_map_lookup_elem(&cgroup_filter_enabled, &zero);
	if (!enabled || !*enabled) {
		return 1;
	}
	return cgroup_targeted(cgid);
}

__noinline u64 podtrace_current_request(void);

static __always_inline struct event *get_event_buf_untagged(void) {
	struct event *e = get_event_buf_unfiltered();
	if (!e || !cgroup_allows(e->cgroup_id))
		return NULL;
	return e;
}

static __always_inline struct event *filtered_event_slot(u32 slot) {
	struct event *e = event_buf_slot(slot);
	if (!e) {
		return NULL;
	}

	if (!cgroup_allows(e->cgroup_id)) {
		return NULL;
	}
	e->correlation_id = podtrace_current_request();
	return e;
}

static __always_inline struct event *get_event_buf(void) {
	return filtered_event_slot(EVENT_BUF_TASK);
}

static const u32 stack_owner_task_key = SCRATCH_OWNER_STACK_TASK;
static const u32 stack_owner_softirq_key = SCRATCH_OWNER_STACK_SOFTIRQ;
static const u32 stack_owner_sched_key = SCRATCH_OWNER_STACK_SCHED;

static __always_inline u64 *stack_buffer_owner(u32 slot) {
	if (slot == EVENT_BUF_SOFTIRQ)
		return bpf_map_lookup_elem(&scratch_owner, &stack_owner_softirq_key);
	if (slot == EVENT_BUF_SCHED)
		return bpf_map_lookup_elem(&scratch_owner, &stack_owner_sched_key);
	return bpf_map_lookup_elem(&scratch_owner, &stack_owner_task_key);
}

static __always_inline void stack_buffer_claim(u32 slot) {
	u64 *owner = stack_buffer_owner(slot);
	if (owner)
		*owner = bpf_get_current_pid_tgid();
	asm volatile("" ::: "memory");
}

static __always_inline int stack_buffer_held(u32 slot) {
	asm volatile("" ::: "memory");
	u64 *owner = stack_buffer_owner(slot);
	return owner && *owner == bpf_get_current_pid_tgid();
}

static __always_inline void capture_user_stack_slot(void *ctx, u32 pid, u32 tid, struct event *e, u32 slot) {
	if (!e) {
		return;
	}
	struct stack_trace_t *trace = bpf_map_lookup_elem(&stack_buf, &slot);
	if (!trace) {
		e->stack_key = 0;
		return;
	}
	stack_buffer_claim(slot);
	trace->nr = 0;
	int sz = bpf_get_stack(ctx, trace->ips, sizeof(trace->ips), BPF_F_USER_STACK);
	if (sz <= 0) {
		e->stack_key = 0;
		return;
	}
	u32 max_frames = sizeof(trace->ips) / sizeof(u64);
	u32 nr_frames = (u32)(sz / sizeof(u64));
	trace->nr = nr_frames > max_frames ? max_frames : nr_frames;
	u64 key = build_stack_key(pid, tid, e->timestamp);
	bpf_map_update_elem(&stack_traces, &key, trace, BPF_ANY);
	if (!stack_buffer_held(slot) || !event_buf_owned(e)) {
		bpf_map_delete_elem(&stack_traces, &key);
		e->stack_key = 0;
		return;
	}
	e->stack_key = key;
}

static inline void capture_user_stack(void *ctx, u32 pid, u32 tid, struct event *e) {
	capture_user_stack_slot(ctx, pid, tid, e, EVENT_BUF_TASK);
}

static __always_inline s32 http_parse_status3(const char *s)
{
	if (s[0] < '0' || s[0] > '9' ||
	    s[1] < '0' || s[1] > '9' ||
	    s[2] < '0' || s[2] > '9')
		return -1;
	return (s32)((s[0] - '0') * 100 + (s[1] - '0') * 10 + (s[2] - '0'));
}

#endif
