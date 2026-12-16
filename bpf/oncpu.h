// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_ONCPU_H
#define PODTRACE_ONCPU_H

#include "common.h"
#include "maps.h"
#include "helpers.h"

#define ONCPU_FLAG_SAMPLER  1
#define ONCPU_FLAG_REQUESTS 2

static __always_inline u32 oncpu_flags(void)
{
	u32 zero = 0;
	u32 *enabled = bpf_map_lookup_elem(&oncpu_enabled, &zero);
	return enabled ? *enabled : 0;
}

static __always_inline int oncpu_is_enabled(void)
{
	return oncpu_flags() != 0;
}

static __always_inline int oncpu_is_go_proc(void)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	return bpf_map_lookup_elem(&oncpu_go_procs, &tgid) != NULL;
}

__noinline int podtrace_emit_request_done(u64 correlation_id, u64 latency_ns, u32 kind);

static __always_inline void oncpu_record_done(u64 correlation_id, u64 latency_ns)
{
	if (!(oncpu_flags() & ONCPU_FLAG_SAMPLER))
		return;
	struct oncpu_request_done done = {
		.latency_ns = latency_ns,
		.cgroup_id = bpf_get_current_cgroup_id(),
	};
	bpf_map_update_elem(&oncpu_requests_done, &correlation_id, &done, BPF_ANY);
}

static __always_inline int oncpu_h3_request_live(u64 conn, u64 stream, u64 correlation_id)
{
	struct h3_adapter_stream_key k = { .tgid = agent_ns_tgid(), .conn = conn, .stream_id = stream };
	u64 *deleted = bpf_map_lookup_elem(&h3_conn_epoch, &k);
	if (deleted && *deleted >= correlation_id)
		return 0;
	struct h3_txn_record *st = bpf_map_lookup_elem(&h3_adapter_streams, &k);
	return st && st->flags == H3_ADAPTER_KIND_ARRIVAL && st->timestamp == correlation_id;
}

static __always_inline int oncpu_request_open(struct oncpu_thread_request *r, u64 now)
{
	if (now - r->correlation_id > ONCPU_REQUEST_MAX_NS)
		return 0;
	if (r->kind == ONCPU_KIND_HTTP1) {
		u64 conn = r->conn;
		struct http_req *live = bpf_map_lookup_elem(&http_reqs, &conn);
		return live && !live->answered && live->start_ns == r->correlation_id;
	}
	if (r->kind == ONCPU_KIND_H2) {
		struct h2_stream_key k = {.conn = r->conn, .stream = (u32)r->stream};
		struct h2_stream_state *st = bpf_map_lookup_elem(&h2_streams, &k);
		return st && st->start_ns == r->correlation_id;
	}
	return 1;
}

static __always_inline void oncpu_note_thread_conn(u64 conn)
{
	u32 tid = (u32)bpf_get_current_pid_tgid();
	if (!bpf_map_lookup_elem(&oncpu_event_loop_threads, &tid))
		return;
	bpf_map_update_elem(&oncpu_thread_conns, &tid, &conn, BPF_ANY);
}

static __always_inline void oncpu_note_socket(u64 sk)
{
	if (!oncpu_is_enabled())
		return;
	u64 *alias = bpf_map_lookup_elem(&oncpu_conn_aliases, &sk);
	oncpu_note_thread_conn(alias ? *alias : sk);
}

static __always_inline void oncpu_alias_socket(u64 sk, u64 conn)
{
	if (oncpu_is_enabled() && sk && conn)
		bpf_map_update_elem(&oncpu_conn_aliases, &sk, &conn, BPF_ANY);
}

static __always_inline void oncpu_begin_thread_request(u32 kind, u64 conn, u64 stream,
						       u64 correlation_id)
{
	if (!oncpu_is_enabled() || oncpu_is_go_proc())
		return;
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct oncpu_thread_request *prev = bpf_map_lookup_elem(&oncpu_thread_requests, &tid);
	if (prev && prev->conn != conn && oncpu_request_open(prev, correlation_id)) {
		u8 one = 1;
		bpf_map_update_elem(&oncpu_event_loop_threads, &tid, &one, BPF_ANY);
	}
	struct oncpu_thread_request r = {
		.correlation_id = correlation_id,
		.conn = conn,
		.stream = stream,
		.kind = kind,
	};
	bpf_map_update_elem(&oncpu_thread_requests, &tid, &r, BPF_ANY);
	bpf_map_update_elem(&oncpu_conn_requests, &conn, &r, BPF_ANY);
	oncpu_note_thread_conn(conn);
}

static __always_inline void oncpu_finish_thread_request(u32 kind, u64 conn, u64 correlation_id,
							u64 latency_ns)
{
	if (!oncpu_is_enabled() || oncpu_is_go_proc())
		return;
	oncpu_record_done(correlation_id, latency_ns);

	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct oncpu_thread_request *r = bpf_map_lookup_elem(&oncpu_thread_requests, &tid);
	if (oncpu_flags() & ONCPU_FLAG_REQUESTS)
		podtrace_emit_request_done(correlation_id, latency_ns, kind);
	if (r && r->correlation_id == correlation_id)
		bpf_map_delete_elem(&oncpu_thread_requests, &tid);
	struct oncpu_thread_request *c = bpf_map_lookup_elem(&oncpu_conn_requests, &conn);
	if (c && c->correlation_id == correlation_id)
		bpf_map_delete_elem(&oncpu_conn_requests, &conn);
}

static __always_inline int oncpu_begin_goroutine(u64 goroutine, u32 kind, u64 correlation_id)
{
	if (!goroutine || !oncpu_is_enabled())
		return 0;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	u8 one = 1;
	bpf_map_update_elem(&oncpu_go_procs, &tgid, &one, BPF_ANY);

	struct oncpu_goroutine_key k = {.tgid = tgid, .goroutine = goroutine};
	struct oncpu_goroutine_request *cur = bpf_map_lookup_elem(&oncpu_goroutine_requests, &k);
	if (cur && cur->kind != kind &&
	    correlation_id - cur->correlation_id < ONCPU_REQUEST_MAX_NS)
		return 0;
	struct oncpu_goroutine_request r = {.correlation_id = correlation_id, .kind = kind};
	return bpf_map_update_elem(&oncpu_goroutine_requests, &k, &r, BPF_ANY) == 0;
}

static __always_inline void oncpu_finish_goroutine(u64 goroutine, u32 kind)
{
	if (!goroutine || !oncpu_is_enabled())
		return;
	struct oncpu_goroutine_key k = {
		.tgid = bpf_get_current_pid_tgid() >> 32,
		.goroutine = goroutine,
	};
	struct oncpu_goroutine_request *r = bpf_map_lookup_elem(&oncpu_goroutine_requests, &k);
	if (!r || r->kind != kind)
		return;
	u64 correlation_id = r->correlation_id;
	u64 now = bpf_ktime_get_ns();
	u64 latency_ns = now > correlation_id ? now - correlation_id : 0;
	oncpu_record_done(correlation_id, latency_ns);
	if (oncpu_flags() & ONCPU_FLAG_REQUESTS)
		podtrace_emit_request_done(correlation_id, latency_ns, REQUEST_DONE_GO | kind);
	bpf_map_delete_elem(&oncpu_goroutine_requests, &k);
}

static __always_inline void oncpu_abandon_goroutine(u64 goroutine, u32 kind)
{
	if (!goroutine || !oncpu_is_enabled())
		return;
	struct oncpu_goroutine_key k = {
		.tgid = bpf_get_current_pid_tgid() >> 32,
		.goroutine = goroutine,
	};
	struct oncpu_goroutine_request *r = bpf_map_lookup_elem(&oncpu_goroutine_requests, &k);
	if (r && r->kind == kind) {
		u64 correlation_id = r->correlation_id;
		bpf_map_delete_elem(&go_request_targets, &correlation_id);
		bpf_map_delete_elem(&oncpu_goroutine_requests, &k);
	}
}

#endif
