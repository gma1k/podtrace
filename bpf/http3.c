// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"

#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

static __always_inline int quic_is_initial(struct __sk_buff *skb, int l4) {
	u8 first = 0;
	if (bpf_skb_load_bytes(skb, l4 + 8, &first, 1) < 0)
		return 0;
	if ((first & 0xC0) != 0xC0)
		return 0;
	u32 version = 0;
	if (bpf_skb_load_bytes(skb, l4 + 9, &version, sizeof(version)) < 0)
		return 0;
	u32 v = bpf_ntohl(version);
	if (v == 0x00000001)
		return (first & 0x30) == 0x00;
	if (v == 0x6b3343cf)
		return (first & 0x30) == 0x10;
	return 0;
}

static __always_inline int quic_budget_take(struct quic_flow_key *k)
{
	u64 now = bpf_ktime_get_ns();
	struct quic_flow_budget *b = bpf_map_lookup_elem(&quic_seen, k);
	if (b && now - b->first_ns <= QUIC_INITIAL_WINDOW_NS) {
		if (b->count >= QUIC_INITIAL_MAX_PKTS)
			return 0;
		b->count += 1;
		return 1;
	}
	struct quic_flow_budget fresh = { .first_ns = now, .count = 1 };
	bpf_map_update_elem(&quic_seen, k, &fresh, BPF_ANY);
	return 1;
}

static __always_inline int quic_cgroup_budget_take(u64 cgroup_id, u8 egress)
{
	struct quic_cgroup_key k = { .cgroup_id = cgroup_id, .egress = egress };
	u64 now = bpf_ktime_get_ns();
	struct quic_cgroup_budget *b = bpf_map_lookup_elem(&quic_cgroup_seen, &k);
	if (b && now - b->window_start <= QUIC_INITIAL_CGROUP_WINDOW_NS) {
		if (b->count >= QUIC_INITIAL_CGROUP_MAX_PKTS)
			return 0;
		b->count += 1;
		return 1;
	}
	struct quic_cgroup_budget fresh = { .window_start = now, .count = 1 };
	bpf_map_update_elem(&quic_cgroup_seen, &k, &fresh, BPF_ANY);
	return 1;
}

static __always_inline void quic_ship(struct __sk_buff *skb, u8 is_v6, u32 addr_off,
				      u32 port_l4_off, u32 lport_l4_off, int l4, u8 egress,
				      int task_pid) {
	struct quic_flow_key k = {};
	k.cgroup_id = bpf_skb_cgroup_id(skb);
	u16 port_be = 0;
	if (bpf_skb_load_bytes(skb, l4 + port_l4_off, &port_be, sizeof(port_be)) < 0)
		return;
	k.dport = bpf_ntohs(port_be);
	if (bpf_skb_load_bytes(skb, l4 + lport_l4_off, &port_be, sizeof(port_be)) < 0)
		return;
	k.lport = bpf_ntohs(port_be);
	if (is_v6) {
		if (bpf_skb_load_bytes(skb, addr_off, k.daddr6, 16) < 0)
			return;
	} else {
		if (bpf_skb_load_bytes(skb, addr_off, k.daddr6, 4) < 0)
			return;
	}
	if (!quic_budget_take(&k) || !quic_cgroup_budget_take(k.cgroup_id, egress))
		return;

	u32 slot = egress ? QUIC_SCRATCH_EGRESS : QUIC_SCRATCH_INGRESS;
	struct quic_initial_record *rec =
		bpf_map_lookup_elem(&quic_initial_scratch, &slot);
	if (!rec)
		return;
	rec->timestamp = bpf_ktime_get_ns();
	rec->cgroup_id = k.cgroup_id;
	rec->pid = (egress && task_pid) ? agent_ns_tgid() : 0;
	__builtin_memset(rec->comm, 0, sizeof(rec->comm));
	rec->family = is_v6 ? 10 : 2;
	rec->egress = egress;
	rec->dport = k.dport;
	rec->lport = k.lport;
	__builtin_memcpy(rec->daddr6, k.daddr6, 16);
	u32 off = (u32)l4 + 8;
	u32 caplen = skb->len > off ? skb->len - off : 0;
	if (caplen > QUIC_PKT_CAP)
		caplen = QUIC_PKT_CAP;
	if (caplen < 20 || bpf_skb_load_bytes(skb, off, rec->pkt, caplen) < 0)
		return;
	rec->pktlen = (u16)caplen;
	bpf_ringbuf_output(&quic_initial_events, rec,
			   __builtin_offsetof(struct quic_initial_record, pkt) + caplen, 0);
}

static __always_inline int http3_egress_run(struct __sk_buff *skb, int task_pid) {
	u8 is_v6 = 0, proto = 0;
	int l4 = l4_offset(skb, &is_v6, &proto);
	if (l4 < 0 || proto != IPPROTO_UDP)
		return 1;
	if (!quic_is_initial(skb, l4))
		return 1;
	quic_ship(skb, is_v6, is_v6 ? 24 : 16, 2, 0, l4, 1, task_pid);
	return 1;
}

SEC("cgroup_skb/egress")
int http3_egress(struct __sk_buff *skb) {
	return http3_egress_run(skb, 1);
}

SEC("cgroup_skb/egress")
int http3_egress__compat(struct __sk_buff *skb) {
	return http3_egress_run(skb, 0);
}

SEC("cgroup_skb/ingress")
int http3_ingress(struct __sk_buff *skb) {
	u8 is_v6 = 0, proto = 0;
	int l4 = l4_offset(skb, &is_v6, &proto);
	if (l4 < 0 || proto != IPPROTO_UDP)
		return 1;
	if (!quic_is_initial(skb, l4))
		return 1;
	quic_ship(skb, is_v6, is_v6 ? 8 : 12, 0, 2, l4, 0, 0);
	return 1;
}