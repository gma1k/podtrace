package agent

import "testing"

func TestTheSpanQueueShareShrinksAsExportersJoin(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	shares := []*spanQueueShare{sending(b, "tenant")}
	if got := shares[0].limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("one exporter may hold %d, want the full SDK queue %d", got, maxSpanQueuePerExporter)
	}
	for len(shares) < nodeSpanQueueBudget/maxSpanQueuePerExporter {
		shares = append(shares, sending(b, "tenant"))
	}
	if got := shares[0].limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("%d exporters may hold %d each, want still %d", len(shares), got, maxSpanQueuePerExporter)
	}
	for len(shares) < 2*nodeSpanQueueBudget/maxSpanQueuePerExporter {
		shares = append(shares, sending(b, "tenant"))
	}
	if got := shares[0].limit(); got != maxSpanQueuePerExporter/2 {
		t.Fatalf("%d exporters may hold %d each, want %d", len(shares), got, maxSpanQueuePerExporter/2)
	}
	for len(shares) < 4000 {
		shares = append(shares, sending(b, "tenant"))
	}
	if got := shares[0].limit(); got != minSpanQueuePerExporter {
		t.Fatalf("%d exporters may hold %d each, want the floor %d", len(shares), got, minSpanQueuePerExporter)
	}
	for _, s := range shares[1:] {
		s.leave()
	}
	if got := shares[0].limit(); got != maxSpanQueuePerExporter {
		t.Fatalf("after the others left the share is %d, want %d", got, maxSpanQueuePerExporter)
	}
}

func TestASpanQueueShareRefusesWhenFullAndRecoversOnRelease(t *testing.T) {
	b := newSpanQueueBudget(int64(minSpanQueuePerExporter))
	s := b.join("tenant")
	for i := 0; i < minSpanQueuePerExporter; i++ {
		if !s.acquire() {
			t.Fatalf("span %d refused below the limit", i)
		}
	}
	if !s.full() || s.acquire() {
		t.Fatal("a full share accepted another span")
	}
	s.release(0)
	if !s.full() {
		t.Fatal("releasing nothing made room")
	}
	s.release(10)
	if s.full() || s.held.Load() != int64(minSpanQueuePerExporter-10) {
		t.Fatalf("after release held=%d full=%v", s.held.Load(), s.full())
	}
}

func TestLeavingTwiceGivesTheShareBackOnce(t *testing.T) {
	b := newSpanQueueBudget(nodeSpanQueueBudget)
	a, other := b.join("tenant"), b.join("tenant")
	a.leave()
	a.leave()
	if got := b.exporterCount(); got != 1 {
		t.Fatalf("exporters = %d after one exporter left twice, want 1", got)
	}
	other.leave()
}

func TestANilBudgetPlacesNoBound(t *testing.T) {
	var b *spanQueueBudget
	s := b.join("tenant")
	if s != nil {
		t.Fatal("a nil budget handed out a share")
	}
	if s.full() || !s.acquire() {
		t.Fatal("a nil share refused a span")
	}
	s.release(5)
	s.leave()
}
