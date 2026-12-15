package ebpf

import (
	"strings"
	"testing"
)

func TestBusyCgroupsYieldInflightSlotsUnderNodeWidePressure(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	if block, ok := mapBlock(maps, "dns_inflight_total"); !ok || !strings.Contains(block, "BPF_MAP_TYPE_ARRAY") {
		t.Fatal("dns_inflight_total must be a single node-wide counter")
	}
	for _, want := range []string{
		"#define DNS_INFLIGHT_CGROUP_FLOOR  256",
		"#define DNS_INFLIGHT_PRESSURE      (3 * DNS_INFLIGHT_CGROUP_BUDGET)",
		"__uint(max_entries, 4 * DNS_INFLIGHT_CGROUP_BUDGET);",
	} {
		if !strings.Contains(maps, want) {
			t.Errorf("maps.h lacks %q", want)
		}
	}
	dns := bpfSource(t, "dns.c")
	admits := functionBody(t, dns, "dns_inflight_admits")
	budget := strings.Index(admits, "if (own >= DNS_INFLIGHT_CGROUP_BUDGET)\n\t\treturn 0;")
	floor := strings.Index(admits, "if (own < DNS_INFLIGHT_CGROUP_FLOOR)\n\t\treturn 1;")
	pressure := strings.Index(admits, "return !total || *total < DNS_INFLIGHT_PRESSURE;")
	if budget < 0 || floor < budget || pressure < floor {
		t.Fatal("a cgroup must stop at its budget, always get its floor, and past that yield to node-wide pressure")
	}
	if !strings.Contains(functionBody(t, dns, "dns_inflight_count"), "__sync_fetch_and_add(total, delta);") {
		t.Error("every counted query must move the node-wide total")
	}
}

func TestHostnameCachePressureIsPerFamily(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	block, ok := mapBlock(maps, "dns_name_pressure")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_ARRAY") || !strings.Contains(block, "__uint(max_entries, 2);") {
		t.Fatal("dns_name_pressure must hold one flag per address family")
	}
	for _, want := range []string{
		"#define DNS_RESOLVED_CGROUP_FLOOR  1024",
		"#define DNS_NAME_PRESSURE_V4 0",
		"#define DNS_NAME_PRESSURE_V6 1",
	} {
		if !strings.Contains(maps, want) {
			t.Errorf("maps.h lacks %q", want)
		}
	}
}
