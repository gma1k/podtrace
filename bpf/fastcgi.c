// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include "protocols.h"

static const struct fastcgi_req fastcgi_req_zero = {};


SEC("kprobe/unix_stream_recvmsg")
int kprobe_unix_stream_recvmsg(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
	struct unix_recv_args args = {.conn = (u64)PT_REGS_PARM1(ctx)};
	args.user_ptr = (u64)msghdr_user_base(msg, &args.avail);
	if (args.user_ptr)
		bpf_map_update_elem(&recvmsg_args, &key, &args, BPF_ANY);
	return 0;
}

struct fcgi_walk {
	u64 base;
	u64 avail;
	u64 off;
	u32 found;
};

#define FCGI_FOUND_URI    1
#define FCGI_FOUND_METHOD 2

static __always_inline void fcgi_copy_value(char *dst, u32 dst_max, const struct fcgi_walk *w,
					    u64 value_at, u64 value_len)
{
	u64 copy = w->avail - value_at;
	if (copy > value_len)
		copy = value_len;
	if (copy > dst_max)
		copy = dst_max;
	barrier_var(copy);
	copy &= dst_max;
	if (bpf_probe_read_user(dst, copy, (void *)(w->base + value_at)) != 0)
		copy = 0;
	dst[copy] = '\0';
}

__noinline int fcgi_param_step(struct fcgi_walk *w, struct event *e)
{
	u8 head[FCGI_PAIR_HEAD_MAX] = {};
	char name[16] = {};

	if (!w || !e)
		return 1;
	if (w->off + 2 > w->avail)
		return 1;
	u64 left = w->avail - w->off;
	if (left >= sizeof(head)) {
		if (bpf_probe_read_user(head, sizeof(head), (void *)(w->base + w->off)) != 0)
			return 1;
	} else if (bpf_probe_read_user(head, left & (sizeof(head) - 1), (void *)(w->base + w->off)) != 0) {
		return 1;
	}

	u32 name_len = 0, value_len = 0;
	u64 name_at = w->off + fcgi_pair_head(head, &name_len, &value_len);
	u64 value_at = name_at + name_len;
	if (value_at >= w->avail)
		return 1;
	w->off = value_at + value_len;

	if (value_len == 0 || (name_len != sizeof("REQUEST_URI") - 1 && name_len != sizeof("REQUEST_METHOD") - 1))
		return 0;
	if (bpf_probe_read_user(name, name_len == sizeof("REQUEST_URI") - 1 ? sizeof("REQUEST_URI") - 1
									     : sizeof("REQUEST_METHOD") - 1,
				(void *)(w->base + name_at)) != 0)
		return 1;
	if (name[0] != 'R' || name[1] != 'E' || name[2] != 'Q' || name[3] != 'U' ||
	    name[4] != 'E' || name[5] != 'S' || name[6] != 'T' || name[7] != '_')
		return 0;
	if (name[8] == 'U' && name[9] == 'R' && name[10] == 'I' && name[11] == '\0') {
		fcgi_copy_value(e->target, MAX_STRING_LEN - 1, w, value_at, value_len);
		w->found |= FCGI_FOUND_URI;
	} else if (name[8] == 'M' && name[9] == 'E' && name[10] == 'T' &&
		   name[11] == 'H' && name[12] == 'O' && name[13] == 'D') {
		fcgi_copy_value(e->details, 15, w, value_at, value_len);
		w->found |= FCGI_FOUND_METHOD;
	}
	return w->found == (FCGI_FOUND_URI | FCGI_FOUND_METHOD);
}

static __always_inline int unix_stream_recvmsg_return(void *ctx, long rc)
{
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	u64 key = get_key(pid, tid);

	struct unix_recv_args *stored = bpf_map_lookup_elem(&recvmsg_args, &key);
	if (!stored) return 0;
	struct unix_recv_args args = *stored;
	u64 user_ptr = args.user_ptr;
	bpf_map_delete_elem(&recvmsg_args, &key);

	long rc_bytes = (int)rc;
	if (rc_bytes <= 0 || !user_ptr) return 0;

	u16 request_id;
	u16 content_len;
	u32 params_buf_offset;

	struct fcgi_pending *pending = bpf_map_lookup_elem(&fastcgi_pending, &args.conn);
	if (pending) {
		struct fcgi_pending p = *pending;
		bpf_map_delete_elem(&fastcgi_pending, &args.conn);
		if (p.expected_body_bytes != 0 && (u32)rc_bytes == p.expected_body_bytes) {
			request_id = (u16)p.request_id;
			content_len = p.content_len;
			params_buf_offset = 0;
			goto emit_params;
		}
	}

	u8 hdr[24] = {};
	u32 read_size = rc_bytes >= 24 ? 24 : (rc_bytes >= FCGI_HEADER_LEN ? FCGI_HEADER_LEN : 0);
	if (read_size == 0)
		return 0;
	if (bpf_probe_read_user(hdr, read_size, (void *)user_ptr) != 0)
		return 0;

	if (hdr[0] != FCGI_VERSION_1)
		return 0;

	if (hdr[1] == FCGI_PARAMS) {
		request_id  = ((u16)hdr[2] << 8) | hdr[3];
		content_len = ((u16)hdr[4] << 8) | hdr[5];
		params_buf_offset = FCGI_HEADER_LEN;

		if ((u32)rc_bytes == FCGI_HEADER_LEN && content_len > 0) {
			u8 padding_len = hdr[6];
			struct fcgi_pending p = {
				.request_id = request_id,
				.content_len = content_len,
				.expected_body_bytes = (u32)content_len + (u32)padding_len,
			};
			bpf_map_update_elem(&fastcgi_pending, &args.conn, &p, BPF_ANY);
			return 0;
		}
	} else if (hdr[1] == FCGI_BEGIN_REQUEST && read_size >= 24 &&
	           hdr[16] == FCGI_VERSION_1 && hdr[17] == FCGI_PARAMS) {
		request_id  = ((u16)hdr[18] << 8) | hdr[19];
		content_len = ((u16)hdr[20] << 8) | hdr[21];
		params_buf_offset = 16 + FCGI_HEADER_LEN;
	} else {
		return 0;
	}
	if (content_len == 0)
		return 0;

emit_params: ;

	struct fcgi_req_key req_key = { .conn = args.conn, .request_id = request_id };

	struct event *e = get_event_buf();
	if (!e) return 0;

	u64 received = (u64)rc_bytes < args.avail ? (u64)rc_bytes : args.avail;
	if (received <= params_buf_offset)
		return 0;
	struct fcgi_walk walk = {
		.base = user_ptr + params_buf_offset,
		.avail = received - params_buf_offset,
	};
	if (walk.avail > content_len)
		walk.avail = content_len;

	e->target[0] = '\0';
	e->details[0] = '\0';
	for (u32 i = 0; i < FCGI_MAX_PARAMS; i++) {
		if (fcgi_param_step(&walk, e))
			break;
	}
	if (!walk.found)
		return 0;

	u64 start_ns = bpf_ktime_get_ns();
	bpf_map_update_elem(&fastcgi_reqs, &req_key, &fastcgi_req_zero, BPF_ANY);
	struct fastcgi_req *req = bpf_map_lookup_elem(&fastcgi_reqs, &req_key);
	if (req) {
		req->start_ns = start_ns;
		bpf_probe_read_kernel_str(req->uri, sizeof(req->uri), e->target);
		bpf_probe_read_kernel_str(req->method, sizeof(req->method), e->details);
	}

	e->timestamp  = start_ns;
	e->pid        = pid;
	e->type       = EVENT_FASTCGI_REQUEST;
	e->latency_ns = 0;
	e->error      = 0;
	e->bytes      = 0;
	e->tcp_state  = 0;
	emit_event(e);
	return 0;
}

SEC("kretprobe/unix_stream_recvmsg")
int kretprobe_unix_stream_recvmsg(struct pt_regs *ctx)
{
	long rc = PT_REGS_RC(ctx);
	return unix_stream_recvmsg_return(ctx, rc);
}

SEC("fexit/unix_stream_recvmsg")
int fexit_unix_stream_recvmsg(u64 *ctx)
{
	u64 rc = 0;
	bpf_get_func_ret(ctx, &rc);
	return unix_stream_recvmsg_return(ctx, (long)rc);
}


SEC("kprobe/unix_stream_sendmsg")
int kprobe_unix_stream_sendmsg(struct pt_regs *ctx)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	u32 pid = agent_ns_tgid();
	u32 tid = (u32)bpf_get_current_pid_tgid();

	struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
	if (!msg) return 0;

	u64 avail = 0;
	void *user_base = msghdr_user_base(msg, &avail);
	if (!user_base) return 0;

	u32 offset = 0;
	u8 hdr[16] = {};
	u8 found_end = 0;
	u16 request_id = 0;
	u32 app_status = 0;

	#pragma unroll
	for (int k = 0; k < FCGI_END_SCAN_RECORDS; k++) {
		if ((u64)offset + sizeof(hdr) > avail)
			break;
		if (bpf_probe_read_user(hdr, sizeof(hdr), (u8 *)user_base + offset) != 0)
			break;
		if (hdr[0] != FCGI_VERSION_1)
			break;
		u16 content_len = ((u16)hdr[4] << 8) | hdr[5];
		u8 padding_len = hdr[6];
		if (hdr[1] == FCGI_END_REQUEST) {
			request_id = ((u16)hdr[2] << 8) | hdr[3];
			app_status = ((u32)hdr[8] << 24) | ((u32)hdr[9] << 16) |
			             ((u32)hdr[10] << 8) | hdr[11];
			found_end = 1;
			break;
		}
		offset += FCGI_HEADER_LEN + (u32)content_len + (u32)padding_len;
	}
	if (!found_end)
		return 0;

	struct fcgi_req_key req_key = { .conn = (u64)PT_REGS_PARM1(ctx), .request_id = request_id };

	struct fastcgi_req *req = bpf_map_lookup_elem(&fastcgi_reqs, &req_key);
	if (!req) return 0;

	struct event *e = get_event_buf();
	if (!e) {
		bpf_map_delete_elem(&fastcgi_reqs, &req_key);
		return 0;
	}

	e->timestamp  = bpf_ktime_get_ns();
	e->pid        = pid;
	e->type       = EVENT_FASTCGI_RESPONSE;
	e->latency_ns = e->timestamp > req->start_ns ? e->timestamp - req->start_ns : 0;
	e->error      = (s32)app_status;
	e->bytes      = 0;
	e->tcp_state  = 0;
	bpf_probe_read_kernel_str(e->target, sizeof(e->target), req->uri);
	bpf_probe_read_kernel_str(e->details, sizeof(e->details), req->method);

	bpf_map_delete_elem(&fastcgi_reqs, &req_key);

	capture_user_stack(ctx, pid, tid, e);
	emit_event(e);
	return 0;
}

