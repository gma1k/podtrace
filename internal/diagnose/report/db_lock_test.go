package report

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

func lockWait(process string, outcome uint32, wait time.Duration) *events.Event {
	return &events.Event{
		Type:        events.EventDBLockWait,
		ProcessName: process,
		TCPState:    outcome | 1<<8,
		LatencyNS:   uint64(wait),
	}
}

func TestDBLockSectionIsEmptyWithoutWaits(t *testing.T) {
	d := &mockDiagnostician{events: []*events.Event{{Type: events.EventDBQuery}}}
	if got := GenerateDBLockSection(d, 10*time.Second); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestDBLockSectionSplitsWaitsFromFailures(t *testing.T) {
	d := &mockDiagnostician{events: []*events.Event{
		lockWait("writer", 0, 20*time.Millisecond),
		lockWait("writer", 0, 60*time.Millisecond),
		lockWait("reader", 0, 10*time.Millisecond),
		lockWait("reader", 1, 50*time.Millisecond),
		lockWait("", 2, 0),
	}}
	got := GenerateDBLockSection(d, 10*time.Second)
	for _, want := range []string{
		"Database Locks Statistics:\n",
		"SQLite lock waits:\n",
		"  Calls that waited or gave up: 5 (0.5/sec)\n",
		"  Waited, then got the lock: 3\n",
		"  Lock wait: avg 30.00ms, max 60.00ms, total 90.00ms\n",
		"  Gave up (SQLITE_BUSY): 1, after 50.00ms waited\n",
		"  Failed (SQLITE_LOCKED): 1, after 0.00ms waited\n",
		"    - writer: 2 calls, 80.00ms waited\n",
		"    - reader: 2 calls, 60.00ms waited\n",
		"    - unknown: 1 calls, 0.00ms waited\n",
		"  Status: WARNING - calls failed on a SQLite lock",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Index(got, "- writer") > strings.Index(got, "- reader") {
		t.Errorf("the process that waited longest must come first:\n%s", got)
	}
}

func TestDBLockSectionWithOnlyWaits(t *testing.T) {
	d := &mockDiagnostician{events: []*events.Event{lockWait("app", 0, 5*time.Millisecond)}}
	got := GenerateDBLockSection(d, time.Second)
	if strings.Contains(got, "Gave up") || strings.Contains(got, "Failed (") {
		t.Errorf("no failures, yet a failure line:\n%s", got)
	}
	if !strings.Contains(got, "Status: WARNING - callers waited on SQLite locks") {
		t.Errorf("missing the wait status:\n%s", got)
	}
}

func TestDBLockSectionNamesOnlyFailuresWhenNothingWaited(t *testing.T) {
	d := &mockDiagnostician{events: []*events.Event{lockWait("app", 1, 0)}}
	got := GenerateDBLockSection(d, time.Second)
	if strings.Contains(got, "Lock wait:") || strings.Contains(got, "Waited, then") {
		t.Errorf("no call waited, yet a wait line:\n%s", got)
	}
}

func TestTopLockWaitersHonoursTheLimitAndTies(t *testing.T) {
	var evs []*events.Event
	for i := 0; i < config.TopProcessesLimit+2; i++ {
		evs = append(evs, lockWait(string(rune('a'+i)), 0, time.Millisecond))
	}
	top := topLockWaiters(evs)
	if len(top) != config.TopProcessesLimit {
		t.Fatalf("%d processes, want %d", len(top), config.TopProcessesLimit)
	}
	if top[0].name != "a" || top[1].name != "b" {
		t.Errorf("ties must order by name: %v", top)
	}
}

func TestLockContentionPointsAtTheDatabaseLocksSection(t *testing.T) {
	section := GenerateDBLockSection(&mockDiagnostician{events: []*events.Event{lockWait("app", 1, 0)}}, time.Second)
	if !strings.HasPrefix(section, "Database Locks Statistics:") {
		t.Fatalf("trigger map points at %q but the section opens with %q", "Database Locks Statistics", strings.SplitN(section, "\n", 2)[0])
	}
}
