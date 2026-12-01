package tracer

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestQUICFlowsPastACgroupsAllowanceAreRefused(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	for i := 0; i < quicNewFlowBurst; i++ {
		if flows.flowFor(quicFlowKey{cgroup: 1, lport: uint16(i)}, 1_000, now) == nil {
			t.Fatalf("flow %d inside the burst was refused", i)
		}
	}
	if flows.flowFor(quicFlowKey{cgroup: 1, lport: 60000}, 1_000, now) != nil {
		t.Fatal("a flow past the burst must be refused")
	}
	if flows.flowFor(quicFlowKey{cgroup: 2, lport: 60000}, 1_000, now) == nil {
		t.Fatal("another cgroup must keep its own allowance")
	}
	if flows.refused != 1 {
		t.Fatalf("refused = %d, want 1", flows.refused)
	}
	if flows.flowFor(quicFlowKey{cgroup: 1, lport: quicNewFlowBurst - 1}, 1_000, now) == nil {
		t.Fatal("a packet of a tracked flow needs no allowance")
	}
	if flows.flowFor(quicFlowKey{cgroup: 1, lport: 60000}, 1_000, now.Add(2*time.Second/quicNewFlowsPerSecond)) == nil {
		t.Fatal("the allowance must refill over time")
	}
}

func TestQUICFlowRestartNeedsAnAllowance(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	key := quicFlowKey{cgroup: 1, lport: 1}
	st := flows.flowFor(key, 1_000, now)
	st.done = true
	flows.admissions[1].tokens = 0
	if flows.flowFor(key, 1_000+quicInitialWindowNs+1, now) != nil {
		t.Fatal("restarting a flow past its BPF window opens a new flow and needs an allowance")
	}
	if !st.done {
		t.Fatal("a refused restart must leave the reported flow as it was")
	}
}

func TestQUICAdmissionsForgetIdleCgroups(t *testing.T) {
	now := time.Now()
	flows := newQUICFlowTable()
	for i := 0; i < quicMaxAdmissions; i++ {
		flows.admit(uint64(i+1), now.Add(-time.Hour))
	}
	flows.admit(1, now)
	flows.admissions[1].tokens = 0
	flows.admit(uint64(quicMaxAdmissions+1), now)
	if len(flows.admissions) != 2 {
		t.Fatalf("%d allowances kept, want the busy cgroup and the new one", len(flows.admissions))
	}
}

func TestQUICInitialReaderCountsRefusedFlows(t *testing.T) {
	tr := newDispatchTestTracer()
	var records [][]byte
	for i := 0; i < 3*quicNewFlowBurst; i++ {
		records = append(records, quicRecord{
			cgroup: 9, addr: net.IPv4(10, 0, 0, 9), dport: 443, lport: uint16(i),
			pkt: []byte{0xc0, 1, 2, 3}, length: 400,
		}.bytes())
	}
	tr.quicReader = &fakeRecordReader{records: records}
	before := l7DropsCounter(t, "h3", "initial_rate_limited")

	var collected, filtered, parsed atomic.Int64
	var filteringDisabled atomic.Bool
	filteringDisabled.Store(true)
	tr.runQUICInitialReader(context.Background(), make(chan *events.Event, 1), nil, &eventCounters{
		collected: &collected, filtered: &filtered, parsed: &parsed, filteringDisabled: &filteringDisabled,
	})
	if got := l7DropsCounter(t, "h3", "initial_rate_limited") - before; got < 1 {
		t.Fatalf("initial_rate_limited delta = %v, want the flood counted", got)
	}
}
