package agent

import (
	"fmt"
	"testing"
)

func sending(b *spanQueueBudget, namespace string) *spanQueueShare {
	s := b.join(namespace)
	s.acquire()
	s.release(1)
	return s
}

func joinMany(b *spanQueueBudget, namespace string, n int) []*spanQueueShare {
	out := make([]*spanQueueShare, n)
	for i := range out {
		out[i] = sending(b, namespace)
	}
	return out
}

func TestManyPodTracesInOneNamespaceShrinkOnlyThatNamespacesShares(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	quiet := sending(b, "quiet")
	noisy := joinMany(b, "noisy", 500)
	if got := quiet.limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("the quiet namespace's exporter may hold %d next to 500 noisy ones, want %d", got, maxSpanQueuePerExporter)
	}
	if got := noisy[0].limit(); got != minSpanQueuePerExporter {
		t.Fatalf("each noisy exporter may hold %d, want the floor %d", got, minSpanQueuePerExporter)
	}
	for _, s := range noisy {
		s.leave()
	}
	if got := quiet.limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("after the noisy namespace left the quiet share is %d", got)
	}
	if got := b.exporterCount(); got != 1 {
		t.Fatalf("exporterCount = %d, want 1", got)
	}
}

func TestANamespaceThatCannotUseItsPartLeavesItToTheOthers(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	a, c := sending(b, "a"), sending(b, "c")
	busy := joinMany(b, "busy", 30)
	if a.limit() != maxSpanQueuePerExporter || c.limit() != maxSpanQueuePerExporter {
		t.Fatalf("single-exporter namespaces hold %d and %d, want %d", a.limit(), c.limit(), maxSpanQueuePerExporter)
	}
	want := int64(nodeSpanQueueBudget-2*maxSpanQueuePerExporter) / 30
	if got := busy[0].limit(); got != want {
		t.Fatalf("each busy exporter may hold %d, want the rest of the budget split 30 ways (%d)", got, want)
	}
}

func TestOneExporterPerNamespaceSplitsTheBudgetAsBefore(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	var shares []*spanQueueShare
	for i := 0; i < 20; i++ {
		shares = append(shares, sending(b, fmt.Sprintf("ns-%d", i)))
	}
	var total int64
	for _, s := range shares {
		got := s.limit()
		if got != nodeSpanQueueBudget/20 && got != nodeSpanQueueBudget/20+1 {
			t.Fatalf("%s may hold %d, want %d", s.namespace, got, nodeSpanQueueBudget/20)
		}
		total += got
	}
	if total > nodeSpanQueueBudget {
		t.Fatalf("the shares add up to %d, over the budget of %d", total, nodeSpanQueueBudget)
	}
}

func TestTheFairSplitNeverHandsOutMoreThanTheBudgetAboveTheFloor(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	sizes := map[string]int{"a": 1, "b": 3, "c": 7, "d": 40, "e": 9}
	shares := map[string][]*spanQueueShare{}
	for ns, n := range sizes {
		shares[ns] = joinMany(b, ns, n)
	}
	var total int64
	for ns, n := range sizes {
		total += shares[ns][0].limit() * int64(n)
	}
	if total > nodeSpanQueueBudget {
		t.Fatalf("the shares add up to %d, over the budget of %d", total, nodeSpanQueueBudget)
	}
}

func TestTheLastExporterLeavingRemovesItsNamespace(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	kept, gone := sending(b, "kept"), b.join("gone")
	gone.leave()
	if got := b.exporterCount(); got != 1 || kept.limit() != maxSpanQueuePerExporter {
		t.Fatalf("exporterCount = %d limit = %d after an idle exporter left", got, kept.limit())
	}
	if _, ok := b.namespaces["gone"]; ok {
		t.Fatal("a namespace with no exporter left is still tracked")
	}
}

func TestASmallShareAsksForAFlushAtHalfAndAFullOneNever(t *testing.T) {
	small := sending(newSpanQueueBudget(int64(minSpanQueuePerExporter)), "tenant")
	for i := int64(1); i < minSpanQueuePerExporter/2; i++ {
		small.acquire()
		if small.wantsFlush() {
			t.Fatalf("a share of %d asks for a flush at %d spans", small.limit(), i)
		}
	}
	small.acquire()
	if !small.wantsFlush() {
		t.Fatalf("a share of %d does not ask for a flush at half (%d spans)", small.limit(), small.held.Load())
	}

	full := sending(newSpanQueueBudget(nodeSpanQueueBudget), "tenant")
	for i := 0; i < maxSpanQueuePerExporter; i++ {
		full.acquire()
	}
	if full.wantsFlush() {
		t.Fatal("a share that lets the processor fill its batch asks for a flush")
	}

	var none *spanQueueShare
	if none.wantsFlush() {
		t.Fatal("a nil share asks for a flush")
	}
}
