package report

import (
	"fmt"
	"sort"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
	"github.com/gma1k/podtrace/internal/diagnose/formatter"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/sanitize"
)

// GenerateDBLockSection reports the time database calls waited for a lock
// another connection held, and the calls that gave up on it.
func GenerateDBLockSection(d Diagnostician, duration time.Duration) string {
	waits := d.FilterEvents(events.EventDBLockWait)
	if len(waits) == 0 {
		return ""
	}

	var acquired []*events.Event
	var busy, locked int
	var busyWait, lockedWait time.Duration
	for _, e := range waits {
		switch e.DBLockOutcome() {
		case events.DBLockBusy:
			busy++
			busyWait += e.Latency()
		case events.DBLockLocked:
			locked++
			lockedWait += e.Latency()
		default:
			acquired = append(acquired, e)
		}
	}

	report := formatter.SectionHeader("Database Locks")
	report += "SQLite lock waits:\n"
	report += fmt.Sprintf("  Calls that waited or gave up: %d (%.1f/sec)\n",
		len(waits), d.CalculateRate(len(waits), duration))
	if stats := analyzer.AnalyzeAcquireWaits(acquired); stats.Count > 0 {
		report += fmt.Sprintf("  Waited, then got the lock: %d\n", stats.Count)
		report += fmt.Sprintf("  Lock wait: avg %s, max %s, total %s\n",
			msString(stats.Avg), msString(stats.Max), msString(stats.Total))
		report += formatter.Percentiles(stats.P50, stats.P95, stats.P99)
	}
	if busy > 0 {
		report += fmt.Sprintf("  Gave up (SQLITE_BUSY): %d, after %s waited\n", busy, msString(busyWait))
	}
	if locked > 0 {
		report += fmt.Sprintf("  Failed (SQLITE_LOCKED): %d, after %s waited\n", locked, msString(lockedWait))
	}

	report += "  Top waiting processes:\n"
	for _, p := range topLockWaiters(waits) {
		report += fmt.Sprintf("    - %s: %d calls, %s waited\n", sanitize.Terminal(p.name), p.calls, msString(p.total))
	}

	switch {
	case busy > 0 || locked > 0:
		report += "  Status: WARNING - calls failed on a SQLite lock; a writer held the database\n"
		report += "          longer than the busy timeout allowed\n"
	default:
		report += "  Status: WARNING - callers waited on SQLite locks; another connection was writing\n"
	}
	return report + "\n"
}

type lockWaiter struct {
	name  string
	calls int
	total time.Duration
}

// topLockWaiters ranks processes by the total time they waited, the name
// first on a tie so the report is stable.
func topLockWaiters(waits []*events.Event) []lockWaiter {
	byName := map[string]*lockWaiter{}
	for _, e := range waits {
		name := e.ProcessName
		if name == "" {
			name = "unknown"
		}
		w, ok := byName[name]
		if !ok {
			w = &lockWaiter{name: name}
			byName[name] = w
		}
		w.calls++
		w.total += e.Latency()
	}
	out := make([]lockWaiter, 0, len(byName))
	for _, w := range byName {
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].total != out[j].total {
			return out[i].total > out[j].total
		}
		return out[i].name < out[j].name
	})
	if len(out) > config.TopProcessesLimit {
		out = out[:config.TopProcessesLimit]
	}
	return out
}

func msString(d time.Duration) string {
	return fmt.Sprintf("%.2fms", float64(d.Nanoseconds())/float64(config.NSPerMS))
}
