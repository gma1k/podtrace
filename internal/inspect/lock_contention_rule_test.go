package inspect

import (
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/gma1k/podtrace/internal/alerting"
)

type lockSeries struct {
	outcome string
	count   uint64
	sum     float64
}

func lockWaitFamily(series ...lockSeries) []*dto.MetricFamily {
	metrics := make([]*dto.Metric, 0, len(series))
	for _, s := range series {
		metrics = append(metrics, histogram(s.count, s.sum,
			workloadLabels(label("db_system", "sqlite"), label("outcome", s.outcome))...))
	}
	return []*dto.MetricFamily{histogramFamily(familyDBLockWait, metrics...)}
}

func TestLockContentionWarnsOnALongMeanWait(t *testing.T) {
	prev := lockWaitFamily(lockSeries{"acquired", 10, 0.1})
	cur := lockWaitFamily(lockSeries{"acquired", 30, 6.1})

	got := evalOnce(t, dbLockContentionRule(), prev, cur, time.Minute)
	if len(got) != 1 {
		t.Fatalf("got %d issues, want 1: %v", len(got), got)
	}
	if got[0].ID != "db.lock_contention" || got[0].Severity != alerting.SeverityWarning {
		t.Errorf("issue = %s %s, want db.lock_contention warning", got[0].ID, got[0].Severity)
	}
	want := "SQLite lock contention: shop/checkout had 20 calls wait a mean of 300ms for a lock another connection held (threshold: 100ms)"
	if got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
}

func TestLockContentionIsCriticalWhenCallsGiveUp(t *testing.T) {
	prev := lockWaitFamily(lockSeries{"acquired", 10, 0.01}, lockSeries{"busy", 0, 0})
	cur := lockWaitFamily(lockSeries{"acquired", 20, 0.02}, lockSeries{"busy", 2, 10})

	got := evalOnce(t, dbLockContentionRule(), prev, cur, time.Minute)
	if len(got) != 1 || got[0].Severity != alerting.SeverityCritical {
		t.Fatalf("got %v, want one critical issue: the application saw SQLITE_BUSY", got)
	}
	want := "SQLite lock contention: shop/checkout had 2 calls give up on a lock another connection held, and 10 more waited a mean of 1ms for one"
	if got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
	if strings.Contains(got[0].Message, "threshold") {
		t.Error("a give-up is not a threshold breach, so the message must not quote one")
	}
}

func TestLockContentionCountsLockedAsAFailure(t *testing.T) {
	prev := lockWaitFamily(lockSeries{"locked", 1, 0})
	cur := lockWaitFamily(lockSeries{"locked", 2, 0})

	got := evalOnce(t, dbLockContentionRule(), prev, cur, time.Minute)
	if len(got) != 1 || got[0].Severity != alerting.SeverityCritical {
		t.Fatalf("got %v, want one critical issue for SQLITE_LOCKED", got)
	}
	want := "SQLite lock contention: shop/checkout had 1 calls give up on a lock another connection held"
	if got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
}

func TestLockContentionNamesAnUnknownSystemAsIs(t *testing.T) {
	got := lockContentionMessage("other", Sample{Namespace: "ns", Workload: "api"}, 1, 0, 0, 0)
	if !strings.HasPrefix(got, "other lock contention:") {
		t.Errorf("message = %q", got)
	}
}

func TestLockContentionStaysQuietOnShortWaits(t *testing.T) {
	prev := lockWaitFamily(lockSeries{"acquired", 10, 0.01})
	cur := lockWaitFamily(lockSeries{"acquired", 1010, 2.01})

	if got := evalOnce(t, dbLockContentionRule(), prev, cur, time.Minute); len(got) != 0 {
		t.Errorf("fired on a 2ms mean wait: %v", got)
	}
}

func TestLockContentionIgnoresACounterReset(t *testing.T) {
	prev := lockWaitFamily(lockSeries{"busy", 50, 100})
	cur := lockWaitFamily(lockSeries{"busy", 3, 6})

	if got := evalOnce(t, dbLockContentionRule(), prev, cur, time.Minute); len(got) != 0 {
		t.Errorf("a restarted agent's counters read as new failures: %v", got)
	}
}

func TestLockContentionThresholdComesFromTheConfiguration(t *testing.T) {
	if DefaultThresholds().LockWaitMean != 100*time.Millisecond {
		t.Fatalf("default lockWaitMean = %v, want 100ms", DefaultThresholds().LockWaitMean)
	}
	if (Thresholds{LockWaitMean: time.Second}).unset() {
		t.Fatal("a configured lockWaitMean alone must count as configured")
	}
}
