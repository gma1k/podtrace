package report

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func poolEvents(n int, typ events.EventType, pool string, latency time.Duration) []*events.Event {
	out := make([]*events.Event, n)
	for i := range out {
		out[i] = &events.Event{Type: typ, Target: pool, Timestamp: uint64(i+1) * 1000, LatencyNS: uint64(latency)}
	}
	return out
}

func TestQueueingInTheApplicationsOwnPoolIsNotHiddenBehindAnOKStatus(t *testing.T) {
	var evs []*events.Event
	evs = append(evs, poolEvents(5, events.EventPoolAcquire, "sqlite-pool", 0)...)
	evs = append(evs, poolEvents(5, events.EventPoolRelease, "sqlite-pool", 0)...)
	evs = append(evs, poolEvents(50, events.EventPoolExhausted, "go-database-sql", 2*time.Second)...)
	got := GeneratePoolSection(&mockDiagnostician{events: evs}, time.Minute)
	if !strings.Contains(got, "queued in the application's own pool are judged below") ||
		!strings.Contains(got, "WARNING - callers queued for a connection") {
		t.Errorf("the OK status reads as covering the queued acquisitions:\n%s", got)
	}
	without := GeneratePoolSection(&mockDiagnostician{events: evs[:10]}, time.Minute)
	if !strings.Contains(without, "OK - Pool operating normally") || strings.Contains(without, "judged below") {
		t.Errorf("nothing queued, yet the status is qualified:\n%s", without)
	}
}
