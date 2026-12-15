// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "agg.h"
#include "sqlite_rules.h"

static __always_inline void sqlite_lock_emit(struct pt_regs *ctx, u64 now, u64 start_ns, u64 slept_ns,
					     u32 outcome, s32 rc)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct event *e = get_event_buf();
	if (!e)
		return;

	e->timestamp = now;
	e->pid = pid;
	e->type = EVENT_DB_LOCK_WAIT;
	e->latency_ns = slept_ns;
	e->error = outcome == SQLITE_LOCK_ACQUIRED ? 0 : rc;
	e->bytes = now > start_ns ? now - start_ns : 0;
	e->tcp_state = outcome | (DB_LOCK_SYSTEM_SQLITE << 8);
	__builtin_memcpy(e->target, "sqlite", 7);

	if (agg_absorbed(e, 0))
		return;

	capture_user_stack(ctx, pid, tid, e);
	emit_event(e);
}

SEC("uprobe/sqlite_lock_enter")
int uprobe_sqlite_lock_enter(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	u64 sp = (u64)PT_REGS_SP(ctx);
	struct sqlite_call *call = bpf_map_lookup_elem(&sqlite_calls, &id);
	if (call && sqlite_call_is_nested(call->outer_sp, sp, call->depth)) {
		call->depth++;
		return 0;
	}

	struct sqlite_call fresh = {
		.start_ns = bpf_ktime_get_ns(),
		.outer_sp = sp,
		.depth = 1,
	};
	bpf_map_update_elem(&sqlite_calls, &id, &fresh, BPF_ANY);
	return 0;
}

SEC("uretprobe/sqlite_lock_exit")
int uretprobe_sqlite_lock_exit(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	struct sqlite_call *call = bpf_map_lookup_elem(&sqlite_calls, &id);
	if (!call)
		return 0;
	if (call->depth > 1) {
		call->depth--;
		return 0;
	}

	u64 start_ns = call->start_ns;
	u64 slept_ns = call->slept_ns;
	bpf_map_delete_elem(&sqlite_calls, &id);

	s64 rc = PT_REGS_RC_INT(ctx);
	u32 outcome = sqlite_lock_outcome(rc);
	if (!sqlite_lock_wait_seen(slept_ns, outcome))
		return 0;

	sqlite_lock_emit(ctx, bpf_ktime_get_ns(), start_ns, slept_ns, outcome, (s32)rc);
	return 0;
}

static __always_inline int sqlite_sleep_begin(void)
{
	u64 id = bpf_get_current_pid_tgid();
	struct sqlite_call *call = bpf_map_lookup_elem(&sqlite_calls, &id);
	if (call)
		call->sleep_start_ns = bpf_ktime_get_ns();
	return 0;
}

static __always_inline int sqlite_sleep_end(void)
{
	u64 id = bpf_get_current_pid_tgid();
	struct sqlite_call *call = bpf_map_lookup_elem(&sqlite_calls, &id);
	if (!call || !call->sleep_start_ns)
		return 0;

	u64 now = bpf_ktime_get_ns();
	if (now > call->sleep_start_ns)
		call->slept_ns += now - call->sleep_start_ns;
	call->sleep_start_ns = 0;
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_nanosleep")
int tracepoint_sqlite_nanosleep_enter(void *ctx)
{
	return sqlite_sleep_begin();
}

SEC("tracepoint/syscalls/sys_exit_nanosleep")
int tracepoint_sqlite_nanosleep_exit(void *ctx)
{
	return sqlite_sleep_end();
}

SEC("tracepoint/syscalls/sys_enter_clock_nanosleep")
int tracepoint_sqlite_clock_nanosleep_enter(void *ctx)
{
	return sqlite_sleep_begin();
}

SEC("tracepoint/syscalls/sys_exit_clock_nanosleep")
int tracepoint_sqlite_clock_nanosleep_exit(void *ctx)
{
	return sqlite_sleep_end();
}
