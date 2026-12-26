package analyzer

import (
	"sort"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

// PoolStats sums up the client-library connections whose acquires and releases
// were traced. Acquisitions that queued on a Go database/sql pool are counted
// by QueueTotal: that pool's acquires and releases are not traced.
type PoolStats struct {
	TotalAcquires   int
	TotalReleases   int
	ReleaseRatio    float64
	PeakConnections int
	AvgConnections  float64
}

// PoolCapacityStats summarises what a Go database/sql pool reported about
// itself while the trace ran: how many connections it held and what ceiling it
// held them against.
type PoolCapacityStats struct {
	Samples     int
	PeakOpen    uint64
	MaxOpen     uint32
	PeakPercent int32
	Limited     bool
}

// AnalyzePoolCapacity folds pool samples into their peak. The BPF side packs
// each sample across three fields the event already carries: Error is the
// utilization percentage, Bytes is numOpen and TCPState is maxOpen.
func AnalyzePoolCapacity(statsEvents []*events.Event) PoolCapacityStats {
	var stats PoolCapacityStats

	for _, e := range statsEvents {
		if e == nil || e.Error < 0 {
			continue
		}
		stats.Samples++
		if e.Bytes > stats.PeakOpen {
			stats.PeakOpen = e.Bytes
		}
		// maxOpen of 0 is SetMaxOpenConns unlimited: there is no ceiling for
		// the count to be a fraction of, so the percentage is not a reading.
		if e.TCPState == 0 {
			continue
		}
		stats.Limited = true
		if e.TCPState > stats.MaxOpen {
			stats.MaxOpen = e.TCPState
		}
		if e.Error > stats.PeakPercent {
			stats.PeakPercent = e.Error
		}
	}

	return stats
}

// AcquireWaitStats summarises time callers spent obtaining a pooled database
// connection, measured end to end across database/sql.(*DB).conn.
type AcquireWaitStats struct {
	Count int
	Total time.Duration
	Avg   time.Duration
	Max   time.Duration
	P50   float64
	P95   float64
	P99   float64
}

// AnalyzeAcquireWaits summarises connection-acquisition waits.
func AnalyzeAcquireWaits(acquireWaitEvents []*events.Event) AcquireWaitStats {
	stats := AcquireWaitStats{Count: len(acquireWaitEvents)}
	if stats.Count == 0 {
		return stats
	}

	waits := make([]float64, 0, len(acquireWaitEvents))
	for _, e := range acquireWaitEvents {
		d := e.Latency()
		stats.Total += d
		if d > stats.Max {
			stats.Max = d
		}
		waits = append(waits, float64(d.Nanoseconds())/float64(config.NSPerMS))
	}

	stats.Avg = stats.Total / time.Duration(stats.Count)
	sort.Float64s(waits)
	stats.P50 = Percentile(waits, 50)
	stats.P95 = Percentile(waits, 95)
	stats.P99 = Percentile(waits, 99)
	return stats
}
