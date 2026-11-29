// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "agg.h"
#include "pool_rules.h"


#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
#define GO_ACQUIRE_GOROUTINE(ctx) ((u64)(ctx)->r14)
#define GO_ACQUIRE_RECV(ctx)      ((u64)(ctx)->ax)
#define GO_ACQUIRE_SUPPORTED 1
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define GO_ACQUIRE_GOROUTINE(ctx) ((u64)(ctx)->regs[28])
#define GO_ACQUIRE_RECV(ctx)      ((u64)PT_REGS_PARM1(ctx))
#define GO_ACQUIRE_SUPPORTED 1
#endif

#define POOL_STATS_INTERVAL_NS (1000ULL * 1000ULL * 1000ULL)
#define POOL_SAMPLE_ONE (1ULL << 32)


#ifdef GO_ACQUIRE_SUPPORTED

struct go_pool_state {
	s64 num_open;
	s64 max_open;
	s64 idle;
};

static __always_inline int go_pool_read(struct pt_regs *ctx, struct go_pool_state *st)
{
	u64 cookie = bpf_get_attach_cookie(ctx);
	struct pool_field_offsets *off = bpf_map_lookup_elem(&pool_offsets, &cookie);
	if (!off)
		return -1;

	u64 db = GO_ACQUIRE_RECV(ctx);
	if (db == 0)
		return -1;

	if (bpf_probe_read_user(&st->num_open, sizeof(st->num_open), (void *)(db + off->num_open)) != 0)
		return -1;
	if (bpf_probe_read_user(&st->max_open, sizeof(st->max_open), (void *)(db + off->max_open)) != 0)
		return -1;
	if (bpf_probe_read_user(&st->idle, sizeof(st->idle), (void *)(db + off->free_conn + 8)) != 0)
		return -1;

	if (st->num_open < 0 || st->max_open < 0 || st->idle < 0 ||
	    st->num_open > 1000000 || st->max_open > 1000000 || st->idle > st->num_open)
		return -1;
	return 0;
}

static __always_inline void emit_pool_stats(u64 now, const struct go_pool_state *st)
{
	u32 tgid = agent_ns_tgid();
	s64 num_open = st->num_open, max_open = st->max_open, idle = st->idle;

	u32 pct = 0;
	if (max_open > 0) {
		pct = (u32)(((u64)(num_open - idle) * 100) / (u64)max_open);
		if (pct > 100)
			pct = 100;
	}

	struct pool_sample *s = bpf_map_lookup_elem(&pool_samples, &tgid);
	if (!s) {
		struct pool_sample fresh = {};
		fresh.last_emit_ns = now;
		fresh.acc = POOL_SAMPLE_ONE | pct;
		fresh.peak_open = (u32)num_open;
		fresh.max_open = (u32)max_open;
		bpf_map_update_elem(&pool_samples, &tgid, &fresh, BPF_NOEXIST);
		return;
	}

	__sync_fetch_and_add(&s->acc, POOL_SAMPLE_ONE | pct);
	if ((u32)num_open > s->peak_open)
		s->peak_open = (u32)num_open;
	s->max_open = (u32)max_open;
	if (now <= s->last_emit_ns || (now - s->last_emit_ns) < POOL_STATS_INTERVAL_NS)
		return;
	s->last_emit_ns = now;

	u64 taken = s->acc;
	__sync_fetch_and_add(&s->acc, -taken);
	u32 samples = (u32)(taken >> 32);
	if (samples == 0)
		return;
	u32 mean = (u32)((taken & 0xffffffffULL) / samples);
	if (mean > 100)
		mean = 100;
	u32 open = s->peak_open;
	u32 max = s->max_open;
	s->peak_open = 0;

	struct event *e = get_event_buf();
	if (!e)
		return;

	e->timestamp = now;
	e->pid = agent_ns_tgid();
	e->type = EVENT_DB_POOL_STATS;
	e->error = (s32)mean;
	e->bytes = (u64)open;
	e->tcp_state = max;

	emit_event(e);
}

SEC("uprobe/go_db_conn")
int uprobe_go_db_conn(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	u64 key = process_scoped_id(GO_ACQUIRE_GOROUTINE(ctx));
	u64 now = bpf_ktime_get_ns();

	if (key == 0)
		return 0;

	struct go_acquire_start start = { .start_ns = now };
	struct go_pool_state pool = {};
	int have_pool = go_pool_read(ctx, &pool) == 0;
	if (have_pool)
		start.exhausted = (u8)go_pool_would_queue(pool.num_open, pool.max_open, pool.idle);
	bpf_map_update_elem(&go_acquire_starts, &key, &start, BPF_ANY);

	if (have_pool)
		emit_pool_stats(now, &pool);
	return 0;
}

static __always_inline void emit_pool_exhausted(u64 now, u64 wait)
{
	struct event *e = get_event_buf();
	if (!e)
		return;

	e->timestamp = now;
	e->pid = agent_ns_tgid();
	e->type = EVENT_POOL_EXHAUSTED;
	e->latency_ns = wait;
	__builtin_memcpy(e->target, "go-database-sql", 16);

	if (agg_absorbed(e, 0))
		return;

	emit_event(e);
}

SEC("uprobe/go_db_conn_ret")
int uprobe_go_db_conn_ret(struct pt_regs *ctx)
{
	u64 key = process_scoped_id(GO_ACQUIRE_GOROUTINE(ctx));
	if (key == 0)
		return 0;

	struct go_acquire_start *start = bpf_map_lookup_elem(&go_acquire_starts, &key);
	if (!start)
		return 0;

	u64 began = start->start_ns;
	u8 exhausted = start->exhausted;
	bpf_map_delete_elem(&go_acquire_starts, &key);

	u64 now = bpf_ktime_get_ns();
	if (now <= began)
		return 0;

	u64 wait = now - began;
	if (exhausted)
		emit_pool_exhausted(now, wait);

	if (wait < MIN_LATENCY_NS)
		return 0;

	struct event *e = get_event_buf();
	if (!e)
		return 0;

	e->timestamp = now;
	e->pid = agent_ns_tgid();
	e->type = EVENT_DB_ACQUIRE;
	e->latency_ns = wait;

	if (agg_absorbed(e, 0))
		return 0;

	emit_event(e);
	return 0;
}

#else

SEC("uprobe/go_db_conn")
int uprobe_go_db_conn(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_db_conn_ret")
int uprobe_go_db_conn_ret(struct pt_regs *ctx) { return 0; }

#endif
