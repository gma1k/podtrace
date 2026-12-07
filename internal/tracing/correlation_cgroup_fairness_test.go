package tracing

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestAFloodingCgroupEvictsItsOwnContextsNotItsNeighbours(t *testing.T) {
	c := newCorrelationCache(100)
	for i := 0; i < 10; i++ {
		c.store(fmt.Sprintf("quiet-%d", i), correlationEntry{traceID: "q", cgroup: 2})
	}
	for i := 0; i < 500; i++ {
		c.store(fmt.Sprintf("flood-%d", i), correlationEntry{traceID: "f", cgroup: 1})
	}

	if got := len(c.m); got != 100 {
		t.Fatalf("cache size = %d, want 100", got)
	}
	for i := 0; i < 10; i++ {
		if _, ok := c.loadDelete(fmt.Sprintf("quiet-%d", i)); !ok {
			t.Fatalf("pending context quiet-%d of the quiet cgroup was evicted by the flooding one", i)
		}
	}
	for i := 410; i < 500; i++ {
		if _, ok := c.loadDelete(fmt.Sprintf("flood-%d", i)); !ok {
			t.Fatalf("the flooding cgroup's newest context flood-%d was evicted", i)
		}
	}
	if c.evicted != 410 {
		t.Fatalf("evicted = %d, want 410", c.evicted)
	}
}

func TestEqualCgroupsGiveUpTheOldestEntry(t *testing.T) {
	c := newCorrelationCache(4)
	c.store("a1", correlationEntry{cgroup: 1})
	c.store("b1", correlationEntry{cgroup: 2})
	c.store("a2", correlationEntry{cgroup: 1})
	c.store("b2", correlationEntry{cgroup: 2})
	c.m["b1"].Value.(*correlationItem).entry.storedNS = c.m["a1"].Value.(*correlationItem).entry.storedNS - 1

	c.store("c1", correlationEntry{cgroup: 3})

	if _, ok := c.loadDelete("b1"); ok {
		t.Fatal("b1 was the oldest entry of the largest cgroups and should have been evicted")
	}
	for _, k := range []string{"a1", "a2", "b2", "c1"} {
		if _, ok := c.loadDelete(k); !ok {
			t.Fatalf("%s was evicted instead of the oldest entry", k)
		}
	}
}

func TestDrainingACgroupForgetsIt(t *testing.T) {
	c := newCorrelationCache(16)
	c.store("answered", correlationEntry{cgroup: 7})
	c.store("abandoned", correlationEntry{cgroup: 8})
	c.m["abandoned"].Value.(*correlationItem).entry.storedNS = time.Now().Add(-time.Hour).UnixNano()

	c.loadDelete("answered")
	c.sweep(time.Minute)

	if len(c.groups) != 0 || len(c.m) != 0 || c.order.Len() != 0 {
		t.Fatalf("groups=%d entries=%d order=%d after draining, want all empty", len(c.groups), len(c.m), c.order.Len())
	}
}

func TestRestoringAKeyKeepsOneEntryInItsCgroup(t *testing.T) {
	c := newCorrelationCache(16)
	c.store("k", correlationEntry{traceID: "old", cgroup: 5})
	c.store("k", correlationEntry{traceID: "new", cgroup: 5})

	if got := c.groups[5].Len(); got != 1 {
		t.Fatalf("cgroup 5 holds %d entries, want 1", got)
	}
	if e, ok := c.loadDelete("k"); !ok || e.traceID != "new" {
		t.Fatalf("k = %+v ok=%v, want the refreshed entry", e, ok)
	}
}

func TestTheEnricherCarriesTheRequestsCgroupIntoTheCache(t *testing.T) {
	enricher := NewContextEnricher()
	req := &events.Event{
		Type:          events.EventHTTPReq,
		CgroupID:      42,
		CorrelationID: 9,
		Details:       "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	}
	if !enricher.Enrich(req) {
		t.Fatal("the request was not enriched")
	}
	if enricher.corr.groups[42] == nil || enricher.corr.groups[42].Len() != 1 {
		t.Fatal("the request's context was not filed under its cgroup")
	}
}

func TestTheManagerCarriesTheRequestsCgroupIntoTheCache(t *testing.T) {
	m := &Manager{corr: newCorrelationCache(16)}
	req := &events.Event{
		Type:          events.EventHTTPReq,
		CgroupID:      43,
		CorrelationID: 9,
		TraceID:       "4bf92f3577b34da6a3ce929d0e0e4736",
		ParentSpanID:  "00f067aa0ba902b7",
	}
	if !m.assignSpanIdentity(req, true) {
		t.Fatal("the request got no span identity")
	}
	if m.corr.groups[43] == nil || m.corr.groups[43].Len() != 1 {
		t.Fatal("the request's context was not filed under its cgroup")
	}
}

func TestPendingRequestsDoNotKeepTheirCapturedHeadersAlive(t *testing.T) {
	enricher := NewContextEnricher()
	header := "x-captured: " + string(make([]byte, 64<<10)) + "\n"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 200; i++ {
		e := &events.Event{
			Type:          events.EventHTTPReq,
			CgroupID:      1,
			CorrelationID: uint64(i + 1),
			Details:       "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n" + strings.Clone(header),
		}
		enricher.Enrich(e)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	if got := len(enricher.corr.m); got != 200 {
		t.Fatalf("pending contexts = %d, want 200", got)
	}
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 4<<20 {
		t.Fatalf("200 pending requests keep %d bytes live, want their ids only (the captured headers are 12.5 MiB)", grown)
	}
}
