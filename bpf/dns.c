// SPDX-License-Identifier: GPL-2.0

#include "common.h"
#include "maps.h"
#include "events.h"
#include "helpers.h"
#include <bpf/bpf_endian.h>

#define IPPROTO_UDP 17
#define IPPROTO_TCP 6
#define DNS_PORT 53
#define DOT_PORT 853
#define DOH_PORT 443
#define IPV6_HEADER_LEN 40
#define DNS_TYPE_A 1
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_AAAA 28
#define MAX_ANSWERS 4
#define MAX_NAME_LABELS 128
#define DNS_OFF_MASK 0x7ff
#define DNS_PTR_MASK 0x3fff
#define DNS_NAME_SCAN_LEN 96
#define IP6_HOPOPTS 0
#define IP6_ROUTING 43
#define IP6_FRAGMENT 44
#define IP6_DSTOPTS 60
#define MAX_IP6_EXTHDR 4

#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif

static __always_inline int l4_offset(struct __sk_buff *skb, u8 *is_v6, u8 *proto_out) {
	__u8 ver = 0;
	if (bpf_skb_load_bytes(skb, 0, &ver, 1) < 0)
		return -1;
	ver >>= 4;
	if (ver == 4) {
		__u8 verihl = 0;
		if (bpf_skb_load_bytes(skb, 0, &verihl, 1) < 0)
			return -1;
		__u8 ihl = (verihl & 0x0f) * 4;
		if (ihl < 20)
			return -1;
		__u8 proto = 0;
		if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0)
			return -1;
		if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
			return -1;
		__u16 frag = 0;
		if (bpf_skb_load_bytes(skb, 6, &frag, sizeof(frag)) < 0)
			return -1;
		if (bpf_ntohs(frag) & 0x1FFF)
			return -1;
		*is_v6 = 0;
		*proto_out = proto;
		return ihl;
	}
	if (ver == 6) {
		__u8 nexthdr = 0;
		if (bpf_skb_load_bytes(skb, 6, &nexthdr, 1) < 0)
			return -1;
		int off = IPV6_HEADER_LEN;
		for (int i = 0; i < MAX_IP6_EXTHDR; i++) {
			if (nexthdr == IPPROTO_UDP || nexthdr == IPPROTO_TCP) {
				*is_v6 = 1;
				*proto_out = nexthdr;
				return off & DNS_OFF_MASK;
			}
			if (nexthdr != IP6_HOPOPTS && nexthdr != IP6_ROUTING &&
			    nexthdr != IP6_FRAGMENT && nexthdr != IP6_DSTOPTS)
				return -1;
			off &= DNS_OFF_MASK;
			__u8 nh = 0;
			if (bpf_skb_load_bytes(skb, off, &nh, 1) < 0)
				return -1;
			if (nexthdr == IP6_FRAGMENT) {
				__u16 fragoff = 0;
				if (bpf_skb_load_bytes(skb, off + 2, &fragoff, sizeof(fragoff)) < 0)
					return -1;
				if (bpf_ntohs(fragoff) & 0xFFF8)
					return -1;
				off += 8;
			} else {
				__u8 hlen = 0;
				if (bpf_skb_load_bytes(skb, off + 1, &hlen, 1) < 0)
					return -1;
				off += ((int)hlen + 1) * 8;
			}
			nexthdr = nh;
		}
		return -1;
	}
	return -1;
}

static __always_inline int dns_msg_offset(struct __sk_buff *skb, int l4, u8 proto, u8 *transport) {
	if (proto == IPPROTO_UDP) {
		*transport = 0;
		return l4 + 8;
	}
	__u8 doff = 0;
	if (bpf_skb_load_bytes(skb, l4 + 12, &doff, 1) < 0)
		return -1;
	int tcphlen = ((doff >> 4) * 4) & 0x3c;
	if (tcphlen < 20)
		return -1;
	*transport = 1;
	return l4 + tcphlen + 2;
}

static __noinline void parse_qname(struct __sk_buff *skb, int off, char *out) {
	int j = 0, label_remaining = 0, need_len = 1;
	for (int i = 0; i < MAX_STRING_LEN - 1; i++) {
		__u8 c = 0;
		if (bpf_skb_load_bytes(skb, off, &c, 1) < 0)
			break;
		off++;
		if (need_len) {
			if (c == 0)
				break;
			if (c > 63)
				break;
			if (j > 0 && j < MAX_STRING_LEN - 1) {
				out[j & (MAX_STRING_LEN - 1)] = '.';
				j++;
			}
			label_remaining = c;
			need_len = 0;
		} else {
			if (j < MAX_STRING_LEN - 1)
				out[j & (MAX_STRING_LEN - 1)] = c;
			j++;
			label_remaining--;
			if (label_remaining <= 0)
				need_len = 1;
		}
	}
}

static __noinline void parse_name_compressed(struct __sk_buff *skb, int dns_off, int off, char *out) {
	__u8 first = 0;
	if (bpf_skb_load_bytes(skb, off, &first, 1) < 0)
		return;
	if ((first & 0xc0) == 0xc0) {
		__u8 lo = 0;
		if (bpf_skb_load_bytes(skb, off + 1, &lo, 1) < 0)
			return;
		off = (dns_off + (((first & 0x3f) << 8) | lo)) & DNS_PTR_MASK;
	}

	int j = 0, label_remaining = 0, need_len = 1;
	for (int i = 0; i < DNS_NAME_SCAN_LEN; i++) {
		__u8 c = 0;
		if (bpf_skb_load_bytes(skb, off, &c, 1) < 0)
			break;
		off++;
		if (need_len) {
			if ((c & 0xc0) == 0xc0)
				break;
			if (c == 0)
				break;
			if (c > 63)
				break;
			if (j > 0 && j < MAX_STRING_LEN - 1) {
				out[j & (MAX_STRING_LEN - 1)] = '.';
				j++;
			}
			label_remaining = c;
			need_len = 0;
		} else {
			if (j < MAX_STRING_LEN - 1)
				out[j & (MAX_STRING_LEN - 1)] = c;
			j++;
			label_remaining--;
			if (label_remaining <= 0)
				need_len = 1;
		}
	}
	out[j & (MAX_STRING_LEN - 1)] = '\0';
}

static __always_inline int is_known_doh(__u32 d) {
	return d == 0x01010101 || // 1.1.1.1 Cloudflare
	       d == 0x01000001 || // 1.0.0.1 Cloudflare
	       d == 0x08080808 || // 8.8.8.8 Google
	       d == 0x04040808 || // 8.8.4.4 Google
	       d == 0x09090909;   // 9.9.9.9 Quad9
}

static __always_inline int is_known_doh6(const u8 *a) {
	if (a[0] == 0x26 && a[1] == 0x06 && a[2] == 0x47 && a[3] == 0x00 &&
	    a[4] == 0x47 && a[5] == 0x00)
		return 1; // 2606:4700:4700:: Cloudflare
	if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x48 && a[3] == 0x60 &&
	    a[4] == 0x48 && a[5] == 0x60)
		return 1; // 2001:4860:4860:: Google
	if (a[0] == 0x26 && a[1] == 0x20 && a[2] == 0x00 && a[3] == 0xfe)
		return 1; // 2620:fe:: Quad9
	return 0;
}

static __always_inline void dns_drop_inc(void) {
	u32 z = 0;
	u64 *c = bpf_map_lookup_elem(&dns_drops, &z);
	if (c)
		(*c)++;
}

static __always_inline int dns_inflight_admits(u64 cgroup_id) {
	s32 *live = bpf_map_lookup_elem(&dns_inflight_cgroup, &cgroup_id);
	s32 own = live ? *live : 0;
	if (own >= DNS_INFLIGHT_CGROUP_BUDGET)
		return 0;
	if (own < DNS_INFLIGHT_CGROUP_FLOOR)
		return 1;
	u32 zero = 0;
	s32 *total = bpf_map_lookup_elem(&dns_inflight_total, &zero);
	return !total || *total < DNS_INFLIGHT_PRESSURE;
}

static __always_inline void dns_inflight_count(u64 cgroup_id, s32 delta) {
	u32 zero = 0;
	s32 *total = bpf_map_lookup_elem(&dns_inflight_total, &zero);
	if (total)
		__sync_fetch_and_add(total, delta);
	s32 *live = bpf_map_lookup_elem(&dns_inflight_cgroup, &cgroup_id);
	if (!live && delta > 0) {
		if (bpf_map_update_elem(&dns_inflight_cgroup, &cgroup_id, &delta, BPF_NOEXIST) == 0)
			return;
		live = bpf_map_lookup_elem(&dns_inflight_cgroup, &cgroup_id);
	}
	if (live)
		__sync_fetch_and_add(live, delta);
}

static __always_inline void dns_inflight_forget(struct dns_flow_key *key) {
	if (bpf_map_delete_elem(&dns_inflight, key) == 0)
		dns_inflight_count(key->cgroup_id, -1);
}

static __always_inline u32 dns_name_next_slot(u64 cgroup_id, u32 family) {
	struct dns_name_cursor_key ck = { .cgroup_id = cgroup_id, .family = family, .writer = DNS_NAME_WRITER_KERNEL };
	u32 *next = bpf_map_lookup_elem(&dns_name_cursor, &ck);
	if (!next) {
		u32 zero = 0;
		bpf_map_update_elem(&dns_name_cursor, &ck, &zero, BPF_NOEXIST);
		next = bpf_map_lookup_elem(&dns_name_cursor, &ck);
		if (!next)
			return DNS_NAME_NO_SLOT;
	}
	u32 slot = *next & (DNS_RESOLVED_CGROUP_BUDGET - 1);
	__sync_fetch_and_add(next, 1);
	return slot;
}

static __always_inline struct dns_resolved_name *dns_name_value(const char *name, u32 slot) {
	u32 zero = 0;
	struct dns_resolved_name *v = bpf_map_lookup_elem(&dns_name_scratch, &zero);
	if (!v)
		return NULL;
	__builtin_memcpy(v->name, name, MAX_STRING_LEN);
	v->slot = slot;
	v->_pad = 0;
	return v;
}

static __always_inline int dns_name_under_pressure(u32 family) {
	u32 *pressure = bpf_map_lookup_elem(&dns_name_pressure, &family);
	return pressure && *pressure;
}

static __always_inline u32 dns_name_floor_slot(u32 slot) {
	return (slot - DNS_RESOLVED_CGROUP_FLOOR) & (DNS_RESOLVED_CGROUP_BUDGET - 1);
}

static __always_inline void dns_recycle_v4(struct dns_name_slot_key *sk, struct dns_resolved_key *ok) {
	struct dns_name_addr *old = bpf_map_lookup_elem(&dns_name_slots, sk);
	if (!old)
		return;
	__builtin_memcpy(&ok->ip, old->addr, sizeof(ok->ip));
	struct dns_resolved_name *held = bpf_map_lookup_elem(&dns_resolved, ok);
	if (held && held->slot == sk->slot)
		bpf_map_delete_elem(&dns_resolved, ok);
}

static __always_inline void dns_recycle_v6(struct dns_name_slot_key *sk, struct dns_v6key *ok) {
	struct dns_name_addr *old = bpf_map_lookup_elem(&dns_name_slots, sk);
	if (!old)
		return;
	__builtin_memcpy(ok->addr, old->addr, sizeof(ok->addr));
	struct dns_resolved_name *held = bpf_map_lookup_elem(&dns_resolved6, ok);
	if (held && held->slot == sk->slot)
		bpf_map_delete_elem(&dns_resolved6, ok);
}

static __always_inline void dns_remember_v4(u64 cgroup_id, u32 ip, const char *name) {
	u32 slot = dns_name_next_slot(cgroup_id, AF_INET);
	if (slot != DNS_NAME_NO_SLOT) {
		struct dns_name_slot_key sk = { .cgroup_id = cgroup_id, .slot = dns_name_floor_slot(slot), .family = AF_INET };
		struct dns_resolved_key ok = { .cgroup_id = cgroup_id };
		if (dns_name_under_pressure(DNS_NAME_PRESSURE_V4))
			dns_recycle_v4(&sk, &ok);
		sk.slot = slot;
		dns_recycle_v4(&sk, &ok);
		struct dns_name_addr addr = {};
		__builtin_memcpy(addr.addr, &ip, sizeof(ip));
		bpf_map_update_elem(&dns_name_slots, &sk, &addr, BPF_ANY);
	}
	struct dns_resolved_name *v = dns_name_value(name, slot);
	if (!v)
		return;
	struct dns_resolved_key rk = { .cgroup_id = cgroup_id, .ip = ip };
	bpf_map_update_elem(&dns_resolved, &rk, v, BPF_ANY);
}

static __always_inline void dns_remember_v6(struct dns_v6key *k6, const char *name) {
	u32 slot = dns_name_next_slot(k6->cgroup_id, AF_INET6);
	if (slot != DNS_NAME_NO_SLOT) {
		struct dns_name_slot_key sk = { .cgroup_id = k6->cgroup_id, .slot = dns_name_floor_slot(slot), .family = AF_INET6 };
		struct dns_v6key ok = { .cgroup_id = k6->cgroup_id };
		if (dns_name_under_pressure(DNS_NAME_PRESSURE_V6))
			dns_recycle_v6(&sk, &ok);
		sk.slot = slot;
		dns_recycle_v6(&sk, &ok);
		struct dns_name_addr addr = {};
		__builtin_memcpy(addr.addr, k6->addr, sizeof(addr.addr));
		bpf_map_update_elem(&dns_name_slots, &sk, &addr, BPF_ANY);
	}
	struct dns_resolved_name *v = dns_name_value(name, slot);
	if (!v)
		return;
	bpf_map_update_elem(&dns_resolved6, k6, v, BPF_ANY);
}

static __always_inline int encrypted_dns_first_seen(struct __sk_buff *skb, u8 is_v6,
						    __u16 dport, __u16 sport) {
	struct encrypted_dns_flow k = {};
	k.cgroup_id = bpf_skb_cgroup_id(skb);
	k.dport = dport;
	k.sport = sport;
	int rc = is_v6 ? bpf_skb_load_bytes(skb, 24, k.daddr6, 16)
		       : bpf_skb_load_bytes(skb, 16, k.daddr6, 4);
	if (rc < 0)
		return 1;
	if (bpf_map_lookup_elem(&encrypted_dns_seen, &k))
		return 0;
	u8 one = 1;
	bpf_map_update_elem(&encrypted_dns_seen, &k, &one, BPF_ANY);
	return 1;
}

static __always_inline void emit_encrypted_dns(struct __sk_buff *skb, u8 is_v6, __u16 port,
					       __u16 sport, int is_doh, int task_pid) {
	if (!encrypted_dns_first_seen(skb, is_v6, port, sport))
		return;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		events_ring_drop_inc();
		dns_drop_inc();
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->timestamp = bpf_ktime_get_ns();
	e->pid = task_pid ? agent_ns_tgid() : 0;
	e->type = EVENT_DNS;
	e->cgroup_id = bpf_skb_cgroup_id(skb);
	e->dns_transport = DNS_SOURCE_ENCRYPTED;
	if (is_v6) {
		u8 a6[16] = {};
		if (bpf_skb_load_bytes(skb, 24, a6, sizeof(a6)) == 0) {
			format_ipv6_port(a6, port, e->target);
			__builtin_memcpy(e->dns_server_ip6, a6, 16);
		}
	} else {
		__u32 daddr = 0;
		if (bpf_skb_load_bytes(skb, 16, &daddr, sizeof(daddr)) == 0) {
			format_ip_port(__builtin_bswap32(daddr), port, e->target);
			e->dns_server_ip = daddr;
		}
	}
	__builtin_memcpy(e->details, is_doh ? "encrypted (DoH)" : "encrypted (DoT)",
			 sizeof("encrypted (DoH)"));
	if (agg_absorbed_untracked(e, 0))
		bpf_ringbuf_discard(e, 0);
	else
		bpf_ringbuf_submit(e, 0);
}

__noinline int dns_skip_name(struct __sk_buff *skb, int off) {
	for (int i = 0; i < MAX_NAME_LABELS; i++) {
		off &= DNS_OFF_MASK;
		__u8 c = 0;
		if (bpf_skb_load_bytes(skb, off, &c, 1) < 0)
			return -1;
		if ((c & 0xc0) == 0xc0)
			return (off + 2) & DNS_OFF_MASK;
		if (c == 0)
			return (off + 1) & DNS_OFF_MASK;
		off += 1 + c;
	}
	return -1;
}

static __always_inline int dns_server_matches(struct __sk_buff *skb,
					      const struct dns_query_state *q,
					      u8 is_v6, int v4_off, int v6_off) {
	if (!is_v6) {
		__u32 addr = 0;
		if (bpf_skb_load_bytes(skb, v4_off, &addr, sizeof(addr)) < 0)
			return 0;
		return addr == q->server_ip;
	}
	__u64 addr6[2] = {};
	if (bpf_skb_load_bytes(skb, v6_off, addr6, sizeof(addr6)) < 0)
		return 0;
	const __u64 *want = (const __u64 *)q->server_ip6;
	return addr6[0] == want[0] && addr6[1] == want[1];
}

static __always_inline int dns_response_matches_query(struct __sk_buff *skb,
						      const struct dns_query_state *q,
						      u8 is_v6, __u16 dport) {
	if (q->client_port != dport)
		return 0;
	if (q->multi_server)
		return 1;
	return dns_server_matches(skb, q, is_v6, 12, 8);
}

static __always_inline int dns_egress_run(struct __sk_buff *skb, int task_pid) {
	u8 is_v6 = 0, proto = 0;
	int l4 = l4_offset(skb, &is_v6, &proto);
	if (l4 < 0)
		return 1;

	__u16 dport = 0;
	if (bpf_skb_load_bytes(skb, l4 + 2, &dport, sizeof(dport)) < 0)
		return 1;
	__u16 dporth = bpf_ntohs(dport);
	__u16 sport = 0;
	bpf_skb_load_bytes(skb, l4, &sport, sizeof(sport));

	if (dporth == DOT_PORT) {
		emit_encrypted_dns(skb, is_v6, DOT_PORT, sport, 0, task_pid);
		return 1;
	}

	if (dporth == DOH_PORT) {
		if (!is_v6) {
			__u32 daddr = 0;
			if (bpf_skb_load_bytes(skb, 16, &daddr, sizeof(daddr)) == 0 && is_known_doh(daddr)) {
				emit_encrypted_dns(skb, 0, DOH_PORT, sport, 1, task_pid);
				return 1;
			}
		} else {
			u8 a6[16] = {};
			if (bpf_skb_load_bytes(skb, 24, a6, sizeof(a6)) == 0 && is_known_doh6(a6)) {
				emit_encrypted_dns(skb, 1, DOH_PORT, sport, 1, task_pid);
				return 1;
			}
		}
	}

	if (dporth != DNS_PORT)
		return 1;

	u8 transport = 0;
	int dns_off = dns_msg_offset(skb, l4, proto, &transport);
	if (dns_off < 0)
		return 1;
	__u16 flags = 0;
	if (bpf_skb_load_bytes(skb, dns_off + 2, &flags, sizeof(flags)) < 0)
		return 1;
	if (bpf_ntohs(flags) & 0x8000)
		return 1;

	__u16 txid = 0;
	if (bpf_skb_load_bytes(skb, dns_off, &txid, sizeof(txid)) < 0)
		return 1;

	struct dns_flow_key key = {};
	key.cgroup_id = bpf_skb_cgroup_id(skb);
	key.txid = bpf_ntohs(txid);

	struct dns_query_state *sent = bpf_map_lookup_elem(&dns_inflight, &key);
	if (sent) {
		sent->last_ns = bpf_ktime_get_ns();
		sent->client_port = sport;
		if (!dns_server_matches(skb, sent, is_v6, 16, 24))
			sent->multi_server = 1;
		return 1;
	}

	struct dns_query_state q = {};
	q.ts_ns = bpf_ktime_get_ns();
	q.last_ns = q.ts_ns;
	q.pid = task_pid ? agent_ns_tgid() : 0;
	q.transport = transport;
	q.client_port = sport;
	if (!is_v6) {
		__u32 daddr = 0;
		if (bpf_skb_load_bytes(skb, 16, &daddr, sizeof(daddr)) == 0)
			q.server_ip = daddr;
	} else {
		bpf_skb_load_bytes(skb, 24, q.server_ip6, sizeof(q.server_ip6));
	}

	parse_qname(skb, dns_off + 12, q.name);
	int qend = dns_skip_name(skb, dns_off + 12);
	__u16 qtype = 0;
	if (qend >= 0 && bpf_skb_load_bytes(skb, qend, &qtype, sizeof(qtype)) == 0)
		q.qtype = bpf_ntohs(qtype);

	if (!dns_inflight_admits(key.cgroup_id)) {
		dns_drop_inc();
	} else {
		long err = bpf_map_update_elem(&dns_inflight, &key, &q, BPF_NOEXIST);
		if (err == 0)
			dns_inflight_count(key.cgroup_id, 1);
		else if (err != -EEXIST)
			dns_drop_inc();
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		events_ring_drop_inc();
		return 1;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->timestamp = q.ts_ns;
	e->pid = q.pid;
	e->type = EVENT_DNS_QUERY;
	e->cgroup_id = key.cgroup_id;
	e->tcp_state = q.qtype;
	e->dns_server_ip = q.server_ip;
	e->dns_transport = q.transport;
	__builtin_memcpy(e->dns_server_ip6, q.server_ip6, 16);
	__builtin_memcpy(e->comm, q.comm, COMM_LEN);
	__builtin_memcpy(e->target, q.name, MAX_STRING_LEN);
	if (agg_absorbed_untracked(e, 0))
		bpf_ringbuf_discard(e, 0);
	else
		bpf_ringbuf_submit(e, 0);
	return 1;
}

SEC("cgroup_skb/egress")
int dns_egress(struct __sk_buff *skb) {
	return dns_egress_run(skb, 1);
}

SEC("cgroup_skb/egress")
int dns_egress__compat(struct __sk_buff *skb) {
	return dns_egress_run(skb, 0);
}

struct dns_payload_meta {
	u64 cgroup_id;
	u64 latency_ns;
	u16 txid;
	u8 rcode;
	u8 is_v6;
	u8 agg_recorded;
};

static const struct dns_payload_budget dns_payload_budget_zero = {};

static __always_inline int dns_payload_budget_take(const u64 *cgroup_id) {
	u64 now = bpf_ktime_get_ns();
	struct dns_payload_budget *b = bpf_map_lookup_elem(&dns_payload_budgets, cgroup_id);
	if (b && (s64)(now - b->window_start) <= (s64)DNS_PAYLOAD_CGROUP_WINDOW_NS) {
		if (b->count >= DNS_PAYLOAD_CGROUP_MAX_RECORDS)
			return 0;
		__sync_fetch_and_add(&b->count, 1);
		return 1;
	}
	if (!b) {
		bpf_map_update_elem(&dns_payload_budgets, cgroup_id, &dns_payload_budget_zero, BPF_ANY);
		b = bpf_map_lookup_elem(&dns_payload_budgets, cgroup_id);
		if (!b)
			return 1;
	}
	b->window_start = now;
	b->count = 1;
	return 1;
}

static __noinline void emit_dns_payload(struct __sk_buff *skb, int dns_off,
					struct dns_query_state *q,
					struct dns_payload_meta *m) {
	u32 zero = 0;
	struct dns_payload_scratch *scr =
		bpf_map_lookup_elem(&dns_payload_scratch_map, &zero);
	if (!scr)
		return;
	__builtin_memset(&scr->rec, 0, sizeof(scr->rec));
	scr->rec.cgroup_id = m->cgroup_id;
	scr->rec.timestamp = bpf_ktime_get_ns();
	scr->rec.latency_ns = m->latency_ns;
	scr->rec.pid = q->pid;
	scr->rec.server_ip = q->server_ip;
	__builtin_memcpy(scr->rec.server_ip6, q->server_ip6, 16);
	scr->rec.txid = m->txid;
	scr->rec.qtype = (u16)q->qtype;
	scr->rec.transport = q->transport;
	scr->rec.is_v6 = m->is_v6;
	scr->rec.rcode = m->rcode;
	scr->rec.agg_recorded = m->agg_recorded;
	__builtin_memcpy(scr->rec.qname, q->name, MAX_STRING_LEN);

	u32 avail = skb->len > (u32)dns_off ? skb->len - (u32)dns_off : 0;
	if (avail > DNS_PAYLOAD_MAX - 1)
		avail = DNS_PAYLOAD_MAX - 1;
	barrier_var(avail);
	avail &= (DNS_PAYLOAD_MAX - 1);
	if (avail == 0) {
		dns_drop_inc();
		return;
	}
	u32 len = avail - 1;
	barrier_var(len);
	len = (len & (DNS_PAYLOAD_MAX - 1)) + 1;
	if (len > DNS_PAYLOAD_MAX - 1) {
		dns_drop_inc();
		return;
	}
	avail = len;
	if (bpf_skb_load_bytes(skb, dns_off, scr->payload, avail) < 0) {
		dns_drop_inc();
		return;
	}
	scr->rec.payload_len = (u16)avail;
	if (bpf_ringbuf_output(&dns_payload_events, scr, sizeof(scr->rec) + avail, 0) < 0)
		dns_drop_inc();
}

struct dns_answer_detail {
	u32 ip;
	int off;
	u16 ancount;
	u8 kind;
};

static __always_inline void dns_fill_answer_event(struct event *e, struct dns_query_state *q,
						  struct dns_flow_key *key, __u16 flagsh, u64 now) {
	__builtin_memset(e, 0, sizeof(*e));
	e->timestamp = now;
	e->pid = q->pid;
	e->type = EVENT_DNS;
	e->cgroup_id = key->cgroup_id;
	e->latency_ns = e->timestamp - q->ts_ns;
	e->error = flagsh & 0x000f;
	e->tcp_state = q->qtype;
	e->dns_server_ip = q->server_ip;
	e->dns_transport = q->transport;
	__builtin_memcpy(e->dns_server_ip6, q->server_ip6, 16);
	__builtin_memcpy(e->comm, q->comm, COMM_LEN);
	__builtin_memcpy(e->target, q->name, MAX_STRING_LEN);
}

static __always_inline void dns_walk_answers(struct __sk_buff *skb, int dns_off, u64 cgroup_id,
					     const char *name, struct dns_answer_detail *d) {
	__u16 ancount = 0;
	if (bpf_skb_load_bytes(skb, dns_off + 6, &ancount, sizeof(ancount)) == 0)
		ancount = bpf_ntohs(ancount);
	d->ancount = ancount;

	int qname_end = dns_skip_name(skb, dns_off + 12);
	int aoff = qname_end + 4;
	int wrote_detail = 0;

	for (int a = 0; a < MAX_ANSWERS; a++) {
		if (a >= ancount || qname_end < 0)
			break;
		aoff = dns_skip_name(skb, aoff);
		if (aoff < 0)
			break;
		aoff &= DNS_OFF_MASK;
		__u16 atype = 0, rdlen = 0;
		if (bpf_skb_load_bytes(skb, aoff, &atype, sizeof(atype)) < 0)
			break;
		atype = bpf_ntohs(atype);
		if (bpf_skb_load_bytes(skb, (aoff + 8) & DNS_OFF_MASK, &rdlen, sizeof(rdlen)) < 0)
			break;
		rdlen = bpf_ntohs(rdlen);
		int rdata = (aoff + 10) & DNS_OFF_MASK;

		if (atype == DNS_TYPE_A) {
			__u32 ip = 0;
			if (bpf_skb_load_bytes(skb, rdata, &ip, sizeof(ip)) == 0) {
				dns_remember_v4(cgroup_id, ip, name);
				d->kind = DNS_TYPE_A;
				d->ip = ip;
				wrote_detail = 1;
			}
		} else if (atype == DNS_TYPE_AAAA) {
			struct dns_v6key k6 = { .cgroup_id = cgroup_id };
			if (bpf_skb_load_bytes(skb, rdata, k6.addr, sizeof(k6.addr)) == 0) {
				dns_remember_v6(&k6, name);
				if (!wrote_detail) {
					d->kind = DNS_TYPE_AAAA;
					d->off = rdata;
					wrote_detail = 1;
				}
			}
		} else if (atype == DNS_TYPE_CNAME && !wrote_detail) {
			d->kind = DNS_TYPE_CNAME;
			d->off = rdata;
			wrote_detail = 1;
		}
		aoff = (rdata + (rdlen & DNS_OFF_MASK)) & DNS_OFF_MASK;
	}
}

SEC("cgroup_skb/ingress")
int dns_ingress(struct __sk_buff *skb) {
	u8 is_v6 = 0, proto = 0;
	int l4 = l4_offset(skb, &is_v6, &proto);
	if (l4 < 0)
		return 1;

	__u16 sport = 0;
	if (bpf_skb_load_bytes(skb, l4, &sport, sizeof(sport)) < 0)
		return 1;
	if (bpf_ntohs(sport) != DNS_PORT)
		return 1;
	__u16 dport = 0;
	if (bpf_skb_load_bytes(skb, l4 + 2, &dport, sizeof(dport)) < 0)
		return 1;

	u8 transport = 0;
	int dns_off = dns_msg_offset(skb, l4, proto, &transport);
	if (dns_off < 0)
		return 1;
	__u16 flags = 0, txid = 0;
	if (bpf_skb_load_bytes(skb, dns_off, &txid, sizeof(txid)) < 0)
		return 1;
	if (bpf_skb_load_bytes(skb, dns_off + 2, &flags, sizeof(flags)) < 0)
		return 1;
	__u16 flagsh = bpf_ntohs(flags);
	if (!(flagsh & 0x8000))
		return 1;

	struct dns_flow_key key = {};
	key.cgroup_id = bpf_skb_cgroup_id(skb);
	key.txid = bpf_ntohs(txid);
	struct dns_query_state *q = bpf_map_lookup_elem(&dns_inflight, &key);
	if (!q)
		return 1;
	if (!dns_response_matches_query(skb, q, is_v6, dport))
		return 1;

	u64 now = bpf_ktime_get_ns();
	u32 pz = 0;
	u32 *payload_on = bpf_map_lookup_elem(&dns_payload_enabled, &pz);
	if (payload_on && *payload_on && dns_payload_budget_take(&key.cgroup_id)) {
		u64 latency = now - q->ts_ns;
		int recorded = 0;
		struct event *pe = bpf_ringbuf_reserve(&events, sizeof(*pe), 0);
		if (pe) {
			dns_fill_answer_event(pe, q, &key, flagsh, now);
			latency = pe->latency_ns;
			recorded = agg_from_event(pe, 0);
			bpf_ringbuf_discard(pe, 0);
		}
		struct dns_payload_meta meta = {
			.cgroup_id = key.cgroup_id,
			.latency_ns = latency,
			.txid = (u16)key.txid,
			.rcode = (u8)(flagsh & 0x000f),
			.is_v6 = is_v6,
			.agg_recorded = (u8)recorded,
		};
		emit_dns_payload(skb, dns_off, q, &meta);
		dns_inflight_forget(&key);
		return 1;
	}

	struct dns_answer_detail d = {};
	dns_walk_answers(skb, dns_off, key.cgroup_id, q->name, &d);
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		events_ring_drop_inc();
		dns_drop_inc();
		dns_inflight_forget(&key);
		return 1;
	}
	dns_fill_answer_event(e, q, &key, flagsh, now);
	e->bytes = d.ancount;

	if (d.kind == DNS_TYPE_A) {
		format_ip_port(__builtin_bswap32(d.ip), 0, e->details);
	} else if (d.kind == DNS_TYPE_AAAA) {
		__u8 addr6[16] = {};
		if (bpf_skb_load_bytes(skb, d.off & DNS_OFF_MASK, addr6, sizeof(addr6)) == 0)
			format_ipv6_port(addr6, 0, e->details);
	} else if (d.kind == DNS_TYPE_CNAME) {
		parse_name_compressed(skb, dns_off, d.off & DNS_OFF_MASK, e->details);
	}

	if (agg_absorbed_untracked(e, 0))
		bpf_ringbuf_discard(e, 0);
	else
		bpf_ringbuf_submit(e, 0);
	dns_inflight_forget(&key);
	return 1;
}