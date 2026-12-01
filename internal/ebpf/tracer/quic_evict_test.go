package tracer

import (
	"testing"
	"time"
)

func TestEvictQUICFlows_DropsStaleKeepsFresh(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	flows.flowFor(quicFlowKey{cgroup: 1}, 1_000, now.Add(-2*quicFlowTTL))
	flows.flowFor(quicFlowKey{cgroup: 2}, 1_000, now.Add(-1*time.Second))
	flows.evict(now)
	if _, ok := flows.flows[quicFlowKey{cgroup: 1}]; ok {
		t.Error("stale flow should have been evicted")
	}
	if _, ok := flows.flows[quicFlowKey{cgroup: 2}]; !ok {
		t.Error("fresh in-progress flow must be retained")
	}
}

func TestEvictQUICFlows_NoWipeWhenAllFresh(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	for i := 0; i < quicMaxTrackedFlows; i++ {
		flows.flowFor(quicFlowKey{cgroup: uint64(i + 1)}, 1_000, now.Add(-time.Duration(quicMaxTrackedFlows-i)*time.Millisecond))
	}
	flows.evict(now)
	if got := len(flows.flows); got != quicMaxTrackedFlows-1 {
		t.Fatalf("expected exactly one eviction, len=%d want %d", got, quicMaxTrackedFlows-1)
	}
	if _, ok := flows.flows[quicFlowKey{cgroup: 1}]; ok {
		t.Error("the least-recently-seen flow should have been evicted")
	}
}

func TestEvictQUICFlows_TouchedFlowOutlivesOlderOnes(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	first := flows.flowFor(quicFlowKey{cgroup: 1}, 1_000, now.Add(-time.Minute))
	flows.flowFor(quicFlowKey{cgroup: 2}, 1_000, now.Add(-time.Minute))
	flows.touch(first, now)
	flows.evict(now)
	if _, ok := flows.flows[quicFlowKey{cgroup: 1}]; !ok {
		t.Error("a flow seen again must move behind the ones that went quiet")
	}
	if _, ok := flows.flows[quicFlowKey{cgroup: 2}]; ok {
		t.Error("the quiet expired flow should have been evicted")
	}
}
