// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "filesystem.h"

struct sched_process_exec_args {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	unsigned int filename_loc;
	int pid;
	int old_pid;
};
_Static_assert(__builtin_offsetof(struct sched_process_exec_args, filename_loc) == 8, "sched_process_exec: filename __data_loc must be at offset 8");
_Static_assert(__builtin_offsetof(struct sched_process_exec_args, pid) == 12, "sched_process_exec: pid must be at offset 12");

SEC("tp/sched/sched_process_exec")
int tracepoint_sched_process_exec(void *ctx) {
	struct sched_process_exec_args args_local = {};
	if (bpf_probe_read_kernel(&args_local, sizeof(args_local), ctx) != 0) {
		return 0;
	}

	struct event *e = get_event_buf();
	if (!e) {
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = agent_ns_tgid();
	e->type = EVENT_EXEC;
	e->latency_ns = 0;
	e->error = 0;
	e->bytes = 0;
	e->tcp_state = 0;
	e->target[0] = '\0';

	unsigned short name_off = (unsigned short)(args_local.filename_loc & 0xffff);
	bpf_probe_read_kernel_str(e->target, sizeof(e->target), (char *)ctx + name_off);

	capture_user_stack(ctx, e->pid, 0, e);
	emit_event(e);
	return 0;
}

SEC("raw_tracepoint/sched_process_fork")
int raw_tracepoint_sched_process_fork(struct bpf_raw_tracepoint_args *ctx) {
	struct task_struct *child = (struct task_struct *)ctx->args[1];
	if (!child)
		return 0;
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	u32 pid = task_ns_tgid(child, (u32)BPF_CORE_READ(child, tgid));
	if (pid == 0)
		return 0;

	struct event *e = get_event_buf();
	if (!e) {
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = pid;
	e->type = EVENT_FORK;
	e->latency_ns = 0;
	e->error = 0;
	e->bytes = 0;
	e->tcp_state = 0;
	BPF_CORE_READ_STR_INTO(&e->comm, child, comm);
	BPF_CORE_READ_STR_INTO(&e->target, child, comm);

	capture_user_stack(ctx, pid, 0, e);
	emit_event(e);
	return 0;
}

SEC("kprobe/do_sys_openat2")
int kprobe_do_sys_openat2(struct pt_regs *ctx) {
	if (!fs_traced())
		return 0;
	struct pair_key key = make_pair_key(PAIR_OPENAT);
	u64 ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start_times, &key, &ts, BPF_ANY);

	const char *filename = (const char *)PT_REGS_PARM2(ctx);
	if (filename) {
		char buf[MAX_STRING_LEN] = {};
		bpf_probe_read_user_str(buf, sizeof(buf), filename);
		bpf_map_update_elem(&syscall_paths, &key, buf, BPF_ANY);
	}

	return 0;
}

SEC("kretprobe/do_sys_openat2")
int kretprobe_do_sys_openat2(struct pt_regs *ctx) {
	u32 pid = agent_ns_tgid();
	struct pair_key key = make_pair_key(PAIR_OPENAT);
	u64 *start_ts = bpf_map_lookup_elem(&start_times, &key);
	if (!start_ts) {
		return 0;
	}

	u64 latency = calc_latency(*start_ts);
	s64 ret = PT_REGS_RC_INT(ctx);

	if (ret >= 0 && !fs_is_regular(fs_file_of_fd((u32)ret))) {
		bpf_map_delete_elem(&syscall_paths, &key);
		bpf_map_delete_elem(&start_times, &key);
		return 0;
	}

	struct event *e = get_event_buf();
	if (!e) {
		bpf_map_delete_elem(&syscall_paths, &key);
		bpf_map_delete_elem(&start_times, &key);
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = pid;
	e->type = EVENT_OPEN;
	e->latency_ns = latency;
	e->error = ret < 0 ? ret : 0;
	e->bytes = ret >= 0 ? (u64)ret : 0;
	e->tcp_state = 0;

	char *path = bpf_map_lookup_elem(&syscall_paths, &key);
	if (path) {
		bpf_probe_read_kernel_str(e->target, sizeof(e->target), path);
		bpf_map_delete_elem(&syscall_paths, &key);
	} else {
		e->target[0] = '\0';
	}

	fs_emit(ctx, e, agg_from_event(e, 0));
	bpf_map_delete_elem(&start_times, &key);
	return 0;
}

static __always_inline u64 task_cred(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	return (u64)BPF_CORE_READ(task, cred);
}

static __always_inline u64 borrowed_cred(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u64 cred = (u64)BPF_CORE_READ(task, cred);
	return cred == (u64)BPF_CORE_READ(task, real_cred) ? 0 : cred;
}

static __always_inline int path_operation_under_other_cred(u32 pair, u64 cred)
{
	struct pair_key key = make_pair_key(pair);
	u64 *began = bpf_map_lookup_elem(&path_operation_creds, &key);
	return began && *began != cred;
}

static __always_inline int is_overlay_work_name(struct dentry *de)
{
	const unsigned char *name = NULL;
	char first = 0;
	if (!de)
		return 0;
	BPF_CORE_READ_INTO(&name, de, d_name.name);
	return name && bpf_probe_read_kernel(&first, sizeof(first), name) == 0 && first == '#';
}

static __noinline int path_operation_is_internal(struct dentry *from, struct dentry *to)
{
	u64 cred = borrowed_cred();
	if (!cred)
		return 0;
	return path_operation_under_other_cred(PAIR_VFS_UNLINK, cred) ||
	       path_operation_under_other_cred(PAIR_VFS_RENAME, cred) ||
	       is_overlay_work_name(from) || is_overlay_work_name(to);
}

static __always_inline void path_operation_begin(struct pair_key *key)
{
	u64 ts = bpf_ktime_get_ns();
	u64 cred = task_cred();
	bpf_map_update_elem(&start_times, key, &ts, BPF_ANY);
	bpf_map_update_elem(&path_operation_creds, key, &cred, BPF_ANY);
}

static __always_inline int path_operation_ended(struct pair_key *key)
{
	u64 cred = borrowed_cred();
	u64 *began = bpf_map_lookup_elem(&path_operation_creds, key);
	if (cred && (!began || *began != cred))
		return 0;
	bpf_map_delete_elem(&path_operation_creds, key);
	return 1;
}

SEC("kprobe/vfs_unlink")
int kprobe_vfs_unlink(struct pt_regs *ctx) {
	if (!fs_traced())
		return 0;
	struct pair_key key = make_pair_key(PAIR_VFS_UNLINK);
	struct dentry *de_parm2 = (struct dentry *)PT_REGS_PARM2(ctx);
	barrier_var(de_parm2);
	struct dentry *de_parm3 = (struct dentry *)PT_REGS_PARM3(ctx);
	barrier_var(de_parm3);
	struct dentry *de = bpf_core_type_exists(struct renamedata) ? de_parm3 : de_parm2;
	if (path_operation_is_internal(de, NULL))
		return 0;
	path_operation_begin(&key);
	if (de) {
		char buf[MAX_STRING_LEN] = {};
		const unsigned char *name = NULL;
		BPF_CORE_READ_INTO(&name, de, d_name.name);
		if (name) {
			bpf_probe_read_kernel_str(buf, sizeof(buf), name);
			bpf_map_update_elem(&syscall_paths, &key, buf, BPF_ANY);
		}
	}
	return 0;
}

SEC("kretprobe/vfs_unlink")
int kretprobe_vfs_unlink(struct pt_regs *ctx) {
	u32 pid = agent_ns_tgid();
	struct pair_key key = make_pair_key(PAIR_VFS_UNLINK);
	u64 *start_ts = bpf_map_lookup_elem(&start_times, &key);
	if (!start_ts || !path_operation_ended(&key))
		return 0;

	u64 latency = calc_latency(*start_ts);
	s64 ret = PT_REGS_RC_INT(ctx);

	struct event *e = get_event_buf();
	if (!e) {
		bpf_map_delete_elem(&syscall_paths, &key);
		bpf_map_delete_elem(&start_times, &key);
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = pid;
	e->type = EVENT_UNLINK;
	e->latency_ns = latency;
	e->error = ret < 0 ? (s32)ret : 0;
	e->bytes = 0;
	e->tcp_state = 0;

	char *path = bpf_map_lookup_elem(&syscall_paths, &key);
	if (path) {
		bpf_probe_read_kernel_str(e->target, sizeof(e->target), path);
		bpf_map_delete_elem(&syscall_paths, &key);
	} else {
		e->target[0] = '\0';
	}

	fs_emit(ctx, e, agg_from_event(e, 0));
	bpf_map_delete_elem(&start_times, &key);
	return 0;
}

SEC("kprobe/vfs_rename")
int kprobe_vfs_rename(struct pt_regs *ctx) {
	if (!fs_traced())
		return 0;
	struct pair_key key = make_pair_key(PAIR_VFS_RENAME);
	struct renamedata *rd = (struct renamedata *)PT_REGS_PARM1(ctx);
	barrier_var(rd);
	struct dentry *old_parm2 = (struct dentry *)PT_REGS_PARM2(ctx);
	barrier_var(old_parm2);
	struct dentry *new_parm4 = (struct dentry *)PT_REGS_PARM4(ctx);
	barrier_var(new_parm4);
	struct dentry *old_de;
	struct dentry *new_de;
	if (bpf_core_type_exists(struct renamedata)) {
		old_de = (struct dentry *)BPF_CORE_READ(rd, old_dentry);
		new_de = (struct dentry *)BPF_CORE_READ(rd, new_dentry);
	} else {
		old_de = old_parm2;
		new_de = new_parm4;
	}
	if (path_operation_is_internal(old_de, new_de))
		return 0;
	path_operation_begin(&key);
	if (old_de && new_de) {
		char buf[MAX_STRING_LEN] = {};
		const unsigned char *old_name = NULL;
		const unsigned char *new_name = NULL;
		BPF_CORE_READ_INTO(&old_name, old_de, d_name.name);
		BPF_CORE_READ_INTO(&new_name, new_de, d_name.name);
		if (old_name)
			bpf_probe_read_kernel_str(buf, MAX_STRING_LEN / 2 - 1, old_name);
		buf[MAX_STRING_LEN / 2 - 1] = '>';
		if (new_name)
			bpf_probe_read_kernel_str(buf + MAX_STRING_LEN / 2, MAX_STRING_LEN / 2, new_name);
		bpf_map_update_elem(&syscall_paths, &key, buf, BPF_ANY);
	}
	return 0;
}

SEC("kretprobe/vfs_rename")
int kretprobe_vfs_rename(struct pt_regs *ctx) {
	u32 pid = agent_ns_tgid();
	struct pair_key key = make_pair_key(PAIR_VFS_RENAME);
	u64 *start_ts = bpf_map_lookup_elem(&start_times, &key);
	if (!start_ts || !path_operation_ended(&key))
		return 0;

	u64 latency = calc_latency(*start_ts);
	s64 ret = PT_REGS_RC_INT(ctx);

	struct event *e = get_event_buf();
	if (!e) {
		bpf_map_delete_elem(&syscall_paths, &key);
		bpf_map_delete_elem(&start_times, &key);
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = pid;
	e->type = EVENT_RENAME;
	e->latency_ns = latency;
	e->error = ret < 0 ? (s32)ret : 0;
	e->bytes = 0;
	e->tcp_state = 0;

	char *path = bpf_map_lookup_elem(&syscall_paths, &key);
	if (path) {
		bpf_probe_read_kernel(e->target, sizeof(e->target), path);
		bpf_map_delete_elem(&syscall_paths, &key);
	} else {
		e->target[0] = '\0';
	}

	fs_emit(ctx, e, agg_from_event(e, 0));
	bpf_map_delete_elem(&start_times, &key);
	return 0;
}

SEC("kprobe/close_fd")
int kprobe_close_fd(struct pt_regs *ctx) {
	if (!fs_traced())
		return 0;
	unsigned int fd = (unsigned int)PT_REGS_PARM1(ctx);
	if (!fs_is_regular(fs_file_of_fd(fd)))
		return 0;
	u32 pid = agent_ns_tgid();

	struct event *e = get_event_buf();
	if (!e) {
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->pid = pid;
	e->type = EVENT_CLOSE;
	e->latency_ns = 0;
	e->error = 0;
	e->bytes = (u64)fd;
	e->tcp_state = 0;
	e->target[0] = '\0';

	fs_emit(ctx, e, agg_from_event(e, 0));
	return 0;
}
