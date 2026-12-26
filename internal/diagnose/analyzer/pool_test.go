package analyzer

import (
	"cmp"
	"slices"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func poolStatsOf(groups ...[]*events.Event) PoolStats {
	evs := slices.Concat(groups...)
	slices.SortStableFunc(evs, func(a, b *events.Event) int { return cmp.Compare(a.Timestamp, b.Timestamp) })
	return SignalTotalsOf(evs).PoolStats()
}

func TestPoolStats(t *testing.T) {
	now := time.Now()
	baseTime := now.UnixNano()

	tests := []struct {
		name             string
		acquireEvents    []*events.Event
		releaseEvents    []*events.Event
		exhaustedEvents  []*events.Event
		wantAcquires     int
		wantReleases     int
		wantExhausted    int
		wantReleaseRatio float64
		wantPeak         int
	}{
		{
			name:             "empty events",
			acquireEvents:    []*events.Event{},
			releaseEvents:    []*events.Event{},
			exhaustedEvents:  []*events.Event{},
			wantAcquires:     0,
			wantReleases:     0,
			wantExhausted:    0,
			wantReleaseRatio: 0,
			wantPeak:         0,
		},
		{
			name: "balanced acquire and release",
			acquireEvents: []*events.Event{
				{Timestamp: uint64(baseTime), Type: events.EventPoolAcquire, Target: "pool1"},
				{Timestamp: uint64(baseTime + 1000000), Type: events.EventPoolAcquire, Target: "pool1"},
			},
			releaseEvents: []*events.Event{
				{Timestamp: uint64(baseTime + 5000000), Type: events.EventPoolRelease, Target: "pool1"},
				{Timestamp: uint64(baseTime + 6000000), Type: events.EventPoolRelease, Target: "pool1"},
			},
			exhaustedEvents:  []*events.Event{},
			wantAcquires:     2,
			wantReleases:     2,
			wantExhausted:    0,
			wantReleaseRatio: 1.0,
			wantPeak:         2,
		},
		{
			name: "pool exhaustion",
			acquireEvents: []*events.Event{
				{Timestamp: uint64(baseTime), Type: events.EventPoolAcquire, Target: "pool1"},
			},
			releaseEvents: []*events.Event{},
			exhaustedEvents: []*events.Event{
				{Timestamp: uint64(baseTime + 10000000), Type: events.EventPoolExhausted, Target: "pool1", LatencyNS: 10000000},
			},
			wantAcquires:     1,
			wantReleases:     0,
			wantExhausted:    1,
			wantReleaseRatio: 0,
			wantPeak:         1,
		},
		{
			name: "multiple pools",
			acquireEvents: []*events.Event{
				{Timestamp: uint64(baseTime), Type: events.EventPoolAcquire, Target: "pool1"},
				{Timestamp: uint64(baseTime + 1000000), Type: events.EventPoolAcquire, Target: "pool2"},
			},
			releaseEvents: []*events.Event{
				{Timestamp: uint64(baseTime + 5000000), Type: events.EventPoolRelease, Target: "pool1"},
			},
			exhaustedEvents:  []*events.Event{},
			wantAcquires:     2,
			wantReleases:     1,
			wantExhausted:    0,
			wantReleaseRatio: 0.5,
			wantPeak:         1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := poolStatsOf(tt.acquireEvents, tt.releaseEvents, tt.exhaustedEvents)

			if stats.TotalAcquires != tt.wantAcquires {
				t.Errorf("TotalAcquires = %d, want %d", stats.TotalAcquires, tt.wantAcquires)
			}
			if stats.TotalReleases != tt.wantReleases {
				t.Errorf("TotalReleases = %d, want %d", stats.TotalReleases, tt.wantReleases)
			}
			if queued := SignalTotalsOf(tt.exhaustedEvents).PoolQueue().Count; queued != tt.wantExhausted {
				t.Errorf("queued = %d, want %d", queued, tt.wantExhausted)
			}
			if stats.ReleaseRatio != tt.wantReleaseRatio {
				t.Errorf("ReleaseRatio = %f, want %f", stats.ReleaseRatio, tt.wantReleaseRatio)
			}
			if stats.PeakConnections != tt.wantPeak {
				t.Errorf("PeakConnections = %d, want %d", stats.PeakConnections, tt.wantPeak)
			}
		})
	}
}

func TestPoolStats_DefaultPoolID(t *testing.T) {
	now := time.Now()
	baseTime := now.UnixNano()

	acquireEvents := []*events.Event{
		{Timestamp: uint64(baseTime), Type: events.EventPoolAcquire, Target: ""},
	}

	stats := poolStatsOf(acquireEvents, []*events.Event{}, []*events.Event{})

	if stats.TotalAcquires != 1 {
		t.Errorf("TotalAcquires = %d, want 1", stats.TotalAcquires)
	}
	if stats.PeakConnections != 1 {
		t.Errorf("PeakConnections = %d, want 1", stats.PeakConnections)
	}
}
