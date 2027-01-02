package ebpf

import (
	"strings"
	"testing"
)

func TestDNSPayloadRecordsAreBudgetedPerCgroup(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	block, ok := mapBlock(maps, "dns_payload_budgets")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") || !strings.Contains(block, "__type(key, u64);") {
		t.Fatal("dns_payload_budgets must be an LRU keyed by cgroup")
	}
	for _, want := range []string{
		"#define DNS_PAYLOAD_CGROUP_MAX_RECORDS 256",
		"#define DNS_PAYLOAD_CGROUP_WINDOW_NS   1000000000ULL",
	} {
		if !strings.Contains(maps, want) {
			t.Errorf("maps.h lacks %q", want)
		}
	}
	dns := bpfSource(t, "dns.c")
	take := functionBody(t, dns, "dns_payload_budget_take")
	for _, want := range []string{
		"(s64)(now - b->window_start) <= (s64)DNS_PAYLOAD_CGROUP_WINDOW_NS",
		"if (b->count >= DNS_PAYLOAD_CGROUP_MAX_RECORDS)\n\t\t\treturn 0;",
		"bpf_map_update_elem(&dns_payload_budgets, cgroup_id, &dns_payload_budget_zero, BPF_ANY);",
		"b->window_start = now;\n\tb->count = 1;\n\treturn 1;",
	} {
		if !strings.Contains(take, want) {
			t.Errorf("dns_payload_budget_take lacks %q", want)
		}
	}
}

func TestAPayloadOverBudgetFallsBackToTheCompactAnswer(t *testing.T) {
	ingress := functionBody(t, bpfSource(t, "dns.c"), "dns_ingress")
	gate := strings.Index(ingress, "if (payload_on && *payload_on && dns_payload_budget_take(&key.cgroup_id)) {")
	compact := strings.Index(ingress, "dns_walk_answers(skb, dns_off, key.cgroup_id, q->name, &d);")
	if gate < 0 || compact < gate {
		t.Fatal("a response past the payload budget must reach the in-kernel answer path")
	}
	match := strings.Index(ingress, "dns_response_matches_query(skb, q, is_v6, dport)")
	if match < 0 || match > gate {
		t.Error("only a response bound to its query may take from the budget")
	}
}
