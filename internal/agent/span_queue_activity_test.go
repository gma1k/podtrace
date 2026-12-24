package agent

import (
	"testing"
	"time"
)

func budgetWithClock(total int64) (*spanQueueBudget, *int64) {
	b := newSpanQueueBudget(total)
	clock := new(int64)
	*clock = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC).UnixNano()
	b.now = func() int64 { return *clock }
	b.lastSweep.Store(*clock)
	return b, clock
}

func TestPodTracesThatSendNothingLeaveTheBudgetToTheOnesThatDo(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	for i := 0; i < 400; i++ {
		b.join("fan-out")
	}
	busy := sending(b, "fan-out")
	if got := busy.limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("the one sending exporter next to 400 silent ones may hold %d, want %d", got, maxSpanQueuePerExporter)
	}
	if got, all := b.activeCount(), b.exporterCount(); got != 1 || all != 401 {
		t.Fatalf("active = %d of %d, want 1 of 401", got, all)
	}
}

func TestAnExporterGoesIdleAfterAQuietSpellAndComesBackWithItsShare(t *testing.T) {
	b, clock := budgetWithClock(nodeSpanQueueBudget)
	shares := joinMany(b, "tenant", 32)
	if got := shares[0].limit(); got != nodeSpanQueueBudget/32 {
		t.Fatalf("32 sending exporters hold %d each, want %d", got, nodeSpanQueueBudget/32)
	}
	*clock += int64(spanQueueIdleAfter)
	shares[0].acquire()
	if got := b.activeCount(); got != 1 {
		t.Fatalf("active = %d after the others stayed quiet for %s, want 1", got, spanQueueIdleAfter)
	}
	if got := shares[0].limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("the only sending exporter may hold %d, want %d", got, maxSpanQueuePerExporter)
	}
	shares[1].acquire()
	if !shares[1].active.Load() || shares[1].limit() != maxSpanQueuePerExporter {
		t.Fatalf("a returning exporter is active=%v with a share of %d", shares[1].active.Load(), shares[1].limit())
	}
}

func TestAnExporterStillHoldingSpansNeverGoesIdle(t *testing.T) {
	b, clock := budgetWithClock(nodeSpanQueueBudget)
	stalled := b.join("tenant")
	stalled.acquire()
	other := sending(b, "other")
	*clock += 2 * int64(spanQueueIdleAfter)
	other.acquire()
	if !stalled.active.Load() {
		t.Fatal("an exporter whose collector still holds its spans went idle")
	}
	if full := stalled.full(); full {
		t.Fatal("an active share with one span is full")
	}
}

func TestTheIdleSweepRunsAtMostOncePerQuietSpell(t *testing.T) {
	b, clock := budgetWithClock(nodeSpanQueueBudget)
	quiet := sending(b, "tenant")
	*clock += int64(spanQueueIdleAfter) - 1
	b.sweepIdle(*clock)
	if !quiet.active.Load() {
		t.Fatal("the sweep ran before a quiet spell had passed")
	}
	*clock++
	b.sweepIdle(*clock)
	if quiet.active.Load() {
		t.Fatal("a quiet exporter stayed active after a full quiet spell")
	}
	quiet.acquire()
	quiet.release(1)
	*clock++
	b.sweepIdle(*clock)
	if !quiet.active.Load() {
		t.Fatal("a second sweep ran inside the same quiet spell")
	}
}

func TestAShareThatShrankAfterItFilledCannotPushTheNodeOverItsBudget(t *testing.T) {
	const total = 1024
	b := newSpanQueueBudget(total)
	first := b.join("tenant")
	for first.acquire() {
	}
	if got := first.held.Load(); got != total {
		t.Fatalf("an exporter alone holds %d, want the whole budget %d", got, total)
	}
	late := b.join("tenant")
	for late.acquire() {
	}
	if got := late.held.Load(); got != minSpanQueuePerExporter {
		t.Fatalf("a late exporter on a full node holds %d, want its floor %d", got, minSpanQueuePerExporter)
	}
	if got := b.held.Load(); got != total+minSpanQueuePerExporter {
		t.Fatalf("the node holds %d, want the budget plus one floor (%d)", got, total+minSpanQueuePerExporter)
	}
	first.release(total)
	if !late.acquire() {
		t.Fatal("a late exporter could not grow once the node had room again")
	}
}

func TestAnIdleShareIsNeverFullAndLeavingItChangesNoShare(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	busy := sending(b, "tenant")
	idle := b.join("tenant")
	if idle.full() {
		t.Fatal("an idle share reports full")
	}
	idle.leave()
	if got := busy.limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("an idle exporter leaving moved the busy share to %d", got)
	}
	if got := b.exporterCount(); got != 1 {
		t.Fatalf("exporterCount = %d, want 1", got)
	}
}

func TestALeftShareIsNotMadeActiveAgain(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	keep := b.join("tenant")
	s := b.join("tenant")
	s.leave()
	b.activate(s)
	if s.active.Load() || b.activeCount() != 0 {
		t.Fatal("a share that left became active")
	}
	keep.leave()
}
