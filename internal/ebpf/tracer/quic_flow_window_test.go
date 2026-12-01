package tracer

import (
	"testing"
	"time"
)

func TestQUICFlowsToTheSameServerAreSeparatedByLocalPort(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	first := flows.flowFor(quicFlowKey{cgroup: 1, port: 443, lport: 40001}, 1_000, now)
	first.done = true
	second := flows.flowFor(quicFlowKey{cgroup: 1, port: 443, lport: 40002}, 2_000, now)
	if second == first || second.done {
		t.Fatal("a second connection to the same server must get its own reassembly state")
	}
}

func TestQUICFlowStartsOverOnceBPFRestartsTheBudget(t *testing.T) {
	now := time.Now()
	key := quicFlowKey{cgroup: 1, port: 443, lport: 40001}
	flows := newQUICFlowTable()
	st := flows.flowFor(key, 1_000, now)
	st.done = true
	st.packets = 1

	if again := flows.flowFor(key, 1_000+quicInitialWindowNs, now); !again.done {
		t.Fatal("packets inside the BPF window belong to the connection already reported")
	}
	reset := flows.flowFor(key, 1_000+quicInitialWindowNs+1, now)
	if reset.done || reset.packets != 0 {
		t.Fatal("packets after the BPF window are a new connection on a reused flow key")
	}
	if reset.windowStart != 1_000+quicInitialWindowNs+1 {
		t.Fatalf("window must restart at the new packet, got %d", reset.windowStart)
	}
}

func TestQUICFlowTableMakesRoomForANewConnection(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	for i := 0; i < quicMaxTrackedFlows; i++ {
		flows.flowFor(quicFlowKey{cgroup: uint64(i + 1), lport: uint16(i)}, 1_000, now.Add(-quicFlowTTL-time.Second))
	}
	key := quicFlowKey{cgroup: 2, port: 443, lport: 1}
	st := flows.flowFor(key, 1_000, now)
	if flows.flows[key] != st {
		t.Fatal("the new connection must be tracked")
	}
	if len(flows.flows) != 1 || flows.order.Len() != 1 {
		t.Fatalf("expired flows must be evicted when the table is full, %d left", len(flows.flows))
	}
}

func TestQUICFlowIgnoresAnOlderStamp(t *testing.T) {
	now := time.Now()
	key := quicFlowKey{cgroup: 1, port: 443, lport: 40001}
	flows := newQUICFlowTable()
	st := flows.flowFor(key, 10_000_000_000, now)
	st.done = true
	if !flows.flowFor(key, 5_000, now).done {
		t.Fatal("a record stamped before the window start must not wrap around into a reset")
	}
}
