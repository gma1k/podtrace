// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "helpers.h"
#include "oncpu.h"

#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)
#define GO_REQUEST_GOROUTINE(ctx) ((u64)(ctx)->r14)
#define GO_REQUEST_SUPPORTED 1
static __always_inline u64 go_request_arg(struct pt_regs *ctx, u32 i)
{
	u64 a0 = ctx->ax, a1 = ctx->bx, a2 = ctx->cx, a3 = ctx->di;
	barrier_var(a0);
	barrier_var(a1);
	barrier_var(a2);
	barrier_var(a3);
	switch (i) {
	case 0:
		return a0;
	case 1:
		return a1;
	case 2:
		return a2;
	case 3:
		return a3;
	}
	return 0;
}
#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define GO_REQUEST_GOROUTINE(ctx) ((u64)(ctx)->regs[28])
#define GO_REQUEST_SUPPORTED 1
static __always_inline u64 go_request_arg(struct pt_regs *ctx, u32 i)
{
	u64 a0 = ctx->regs[0], a1 = ctx->regs[1], a2 = ctx->regs[2], a3 = ctx->regs[3];
	barrier_var(a0);
	barrier_var(a1);
	barrier_var(a2);
	barrier_var(a3);
	switch (i) {
	case 0:
		return a0;
	case 1:
		return a1;
	case 2:
		return a2;
	case 3:
		return a3;
	}
	return 0;
}
#endif

#ifdef GO_REQUEST_SUPPORTED

#define GO_TARGET_HTTP_REQUEST 1
#define GO_TARGET_DIRECT       2
#define GO_TARGET_INDIRECT     3
#define GO_METHOD_MAX          15
#define GO_PATH_AFTER_METHOD   (MAX_STRING_LEN - 2 - GO_METHOD_MAX)

static const struct go_request_target go_request_target_zero = {};

static __always_inline int go_read_string(struct go_string *s, u64 at)
{
	return at && bpf_probe_read_user(s, sizeof(*s), (void *)at) == 0 && s->ptr && s->len;
}

static __always_inline void go_request_name(struct pt_regs *ctx, u64 correlation_id)
{
	u64 code = bpf_get_attach_cookie(ctx);
	u32 mode = (code >> 40) & 0xff;
	u64 base = go_request_arg(ctx, (code >> 32) & 0xff);
	u64 a = code & 0xffff;
	u64 b = (code >> 16) & 0xffff;
	if (!mode || !base)
		return;

	struct go_string method = {};
	struct go_string path = {};
	switch (mode) {
	case GO_TARGET_HTTP_REQUEST: {
		u64 url = 0;
		if (!go_read_string(&method, base + a) || method.len > GO_METHOD_MAX)
			return;
		if (bpf_probe_read_user(&url, sizeof(url), (void *)(base + b)) != 0 ||
		    !go_read_string(&path, url + GO_URL_PATH_OFF))
			return;
		break;
	}
	case GO_TARGET_DIRECT:
		if (!go_read_string(&path, base + a))
			return;
		break;
	case GO_TARGET_INDIRECT: {
		u64 inner = 0;
		if (bpf_probe_read_user(&inner, sizeof(inner), (void *)(base + a)) != 0 ||
		    !go_read_string(&path, inner + b))
			return;
		break;
	}
	default:
		return;
	}

	char first = 0;
	if (bpf_probe_read_user(&first, 1, (void *)path.ptr) != 0 || (first != '/' && first != '*'))
		return;
	if (bpf_map_update_elem(&go_request_targets, &correlation_id, &go_request_target_zero, BPF_ANY) != 0)
		return;
	struct go_request_target *t = bpf_map_lookup_elem(&go_request_targets, &correlation_id);
	if (!t)
		return;

	u32 n = 0;
	int failed;
	if (!method.len) {
		n = path.len < MAX_STRING_LEN - 1 ? (u32)path.len : MAX_STRING_LEN - 1;
		failed = bpf_probe_read_user(t->target, n & (MAX_STRING_LEN - 1), (void *)path.ptr);
	} else {
		u32 m = method.len & GO_METHOD_MAX;
		failed = bpf_probe_read_user(t->target, m, (void *)method.ptr);
		t->target[m] = ' ';
		n = path.len < GO_PATH_AFTER_METHOD ? (u32)path.len : GO_PATH_AFTER_METHOD;
		if (!failed)
			failed = bpf_probe_read_user(&t->target[m + 1], n & (MAX_STRING_LEN - 1), (void *)path.ptr);
	}
	if (failed)
		bpf_map_delete_elem(&go_request_targets, &correlation_id);
}

static __always_inline int go_request_begin(struct pt_regs *ctx, u32 kind)
{
	if (!cgroup_allows(bpf_get_current_cgroup_id()))
		return 0;
	u64 correlation_id = request_id_now();
	if (oncpu_begin_goroutine(GO_REQUEST_GOROUTINE(ctx), kind, correlation_id) &&
	    (oncpu_flags() & ONCPU_FLAG_REQUESTS))
		go_request_name(ctx, correlation_id);
	return 0;
}

static __always_inline int go_request_end(struct pt_regs *ctx, u32 kind)
{
	oncpu_finish_goroutine(GO_REQUEST_GOROUTINE(ctx), kind);
	return 0;
}

SEC("uprobe/go_nethttp_serve")
int uprobe_go_nethttp_serve(struct pt_regs *ctx) { return go_request_begin(ctx, ONCPU_GO_NETHTTP); }

SEC("uprobe/go_nethttp_serve_ret")
int uprobe_go_nethttp_serve_ret(struct pt_regs *ctx) { return go_request_end(ctx, ONCPU_GO_NETHTTP); }

SEC("uprobe/go_h2_handler")
int uprobe_go_h2_handler(struct pt_regs *ctx) { return go_request_begin(ctx, ONCPU_GO_H2); }

SEC("uprobe/go_h2_handler_ret")
int uprobe_go_h2_handler_ret(struct pt_regs *ctx) { return go_request_end(ctx, ONCPU_GO_H2); }

SEC("uprobe/go_h2_serve_conn")
int uprobe_go_h2_serve_conn(struct pt_regs *ctx)
{
	oncpu_abandon_goroutine(GO_REQUEST_GOROUTINE(ctx), ONCPU_GO_NETHTTP);
	return 0;
}

SEC("uprobe/go_grpc_handle_stream")
int uprobe_go_grpc_handle_stream(struct pt_regs *ctx) { return go_request_begin(ctx, ONCPU_GO_GRPC); }

SEC("uprobe/go_grpc_handle_stream_ret")
int uprobe_go_grpc_handle_stream_ret(struct pt_regs *ctx) { return go_request_end(ctx, ONCPU_GO_GRPC); }

#else

SEC("uprobe/go_nethttp_serve")
int uprobe_go_nethttp_serve(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_nethttp_serve_ret")
int uprobe_go_nethttp_serve_ret(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_h2_handler")
int uprobe_go_h2_handler(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_h2_handler_ret")
int uprobe_go_h2_handler_ret(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_h2_serve_conn")
int uprobe_go_h2_serve_conn(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_grpc_handle_stream")
int uprobe_go_grpc_handle_stream(struct pt_regs *ctx) { return 0; }

SEC("uprobe/go_grpc_handle_stream_ret")
int uprobe_go_grpc_handle_stream_ret(struct pt_regs *ctx) { return 0; }

#endif
