// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "l7_rules.h"

static __always_inline void mc_store_op(u8 op, u64 error_ptr, u64 value_len_ptr, u64 bytes)
{
	struct pair_key key = make_pair_key(PAIR_MEMCACHED);
	struct memcached_op st = {
		.start_ns = bpf_ktime_get_ns(),
		.error_ptr = error_ptr,
		.value_len_ptr = value_len_ptr,
		.bytes = bytes,
		.op = op,
	};
	bpf_map_update_elem(&memcached_ops, &key, &st, BPF_ANY);
}

static __always_inline s32 mc_get_rc(const struct memcached_op *st, u64 value)
{
	if (value)
		return MEMCACHED_SUCCESS;
	s32 rc = 0;
	if (!st->error_ptr || bpf_probe_read_user(&rc, sizeof(rc), (void *)st->error_ptr) != 0)
		return -1;
	return rc;
}

static __always_inline void mc_op_name(char *out, u8 op)
{
	if (op == MEMCACHED_OP_GET)
		__builtin_memcpy(out, "get", 4);
	else if (op == MEMCACHED_OP_SET)
		__builtin_memcpy(out, "set", 4);
	else
		__builtin_memcpy(out, "delete", 7);
}

static __always_inline int mc_emit(struct pt_regs *ctx)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct pair_key key = make_pair_key(PAIR_MEMCACHED);
	struct memcached_op *st = bpf_map_lookup_elem(&memcached_ops, &key);
	if (!st)
		return 0;

	u8 op = st->op;
	u64 latency = calc_latency(st->start_ns);
	u64 bytes = st->bytes;
	s32 rc;
	if (op == MEMCACHED_OP_GET) {
		u64 value = PT_REGS_RC(ctx);
		rc = mc_get_rc(st, value);
		if (value && st->value_len_ptr) {
			u64 vlen = 0;
			if (bpf_probe_read_user(&vlen, sizeof(vlen), (void *)st->value_len_ptr) == 0)
				bytes = vlen;
		}
	} else {
		rc = (s32)PT_REGS_RC(ctx);
	}
	s32 error = rc < 0 ? -1 : mc_status_error(op, rc);
	u32 result = mc_is_miss(op, rc) ? MEMCACHED_RESULT_MISS : 0;
	bpf_map_delete_elem(&memcached_ops, &key);

	struct event *e = get_event_buf();
	if (!e)
		return 0;

	e->timestamp  = bpf_ktime_get_ns();
	e->pid        = pid;
	e->type       = EVENT_MEMCACHED_CMD;
	e->latency_ns = latency;
	e->error      = error;
	e->tcp_state  = result;
	e->bytes      = bytes;
	mc_op_name(e->details, op);
	e->target[0] = '\0';

	capture_user_stack(ctx, pid, tid, e);
	emit_event(e);
	return 0;
}

SEC("uprobe/memcached_get")
int uprobe_memcached_get(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	if (!PT_REGS_PARM2(ctx))
		return 0;
	mc_store_op(MEMCACHED_OP_GET, (u64)PT_REGS_PARM6(ctx), (u64)PT_REGS_PARM4(ctx), 0);
	return 0;
}

SEC("uretprobe/memcached_get")
int uretprobe_memcached_get(struct pt_regs *ctx)
{
	return mc_emit(ctx);
}

SEC("uprobe/memcached_set")
int uprobe_memcached_set(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	if (!PT_REGS_PARM2(ctx))
		return 0;
	mc_store_op(MEMCACHED_OP_SET, 0, 0, (u64)PT_REGS_PARM5(ctx));
	return 0;
}

SEC("uretprobe/memcached_set")
int uretprobe_memcached_set(struct pt_regs *ctx)
{
	return mc_emit(ctx);
}

SEC("uprobe/memcached_delete")
int uprobe_memcached_delete(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	if (!PT_REGS_PARM2(ctx))
		return 0;
	mc_store_op(MEMCACHED_OP_DELETE, 0, 0, 0);
	return 0;
}

SEC("uretprobe/memcached_delete")
int uretprobe_memcached_delete(struct pt_regs *ctx)
{
	return mc_emit(ctx);
}
