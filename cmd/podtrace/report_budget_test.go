package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose"
)

func TestAReportWithoutADeadlineGetsTheConfiguredTimeout(t *testing.T) {
	if got := reportBudget(time.Time{}, time.Now()); got != config.ReportGenerationTimeout {
		t.Fatalf("budget = %s, want %s", got, config.ReportGenerationTimeout)
	}
}

func TestADeadlineLeavesTimeToDeliverTheReport(t *testing.T) {
	now := time.Now()
	got := reportBudget(now.Add(reportDeliveryReserve+7*time.Second), now)
	if got != 7*time.Second {
		t.Fatalf("budget = %s, want 7s so delivery keeps its %s", got, reportDeliveryReserve)
	}
}

func TestADistantDeadlineKeepsTheConfiguredTimeout(t *testing.T) {
	now := time.Now()
	if got := reportBudget(now.Add(time.Hour), now); got != config.ReportGenerationTimeout {
		t.Fatalf("budget = %s, want %s", got, config.ReportGenerationTimeout)
	}
}

func TestASpentDeadlineStillGivesTheReportItsMinimum(t *testing.T) {
	now := time.Now()
	if got := reportBudget(now.Add(-time.Minute), now); got != minReportBudget {
		t.Fatalf("budget = %s, want %s", got, minReportBudget)
	}
}

func TestEachPodGetsItsShareOfWhatIsLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	share, done := podShare(ctx, 4)
	defer done()
	end, ok := share.Deadline()
	if !ok {
		t.Fatal("a pod's share has no deadline")
	}
	if left := time.Until(end); left > 2*time.Second || left < time.Second {
		t.Fatalf("share = %s, want about a quarter of 8s", left)
	}
}

func TestAPodShareWithoutADeadlineHasNone(t *testing.T) {
	share, done := podShare(context.Background(), 3)
	defer done()
	if _, ok := share.Deadline(); ok {
		t.Fatal("a share of an unbounded run has a deadline")
	}
}

func multiPodDiagnosis() *diagnose.Diagnostician {
	d := diagnose.NewDiagnosticianWithThresholds(errorRateThreshold, rttSpikeThreshold, fsSlowThreshold)
	for _, pod := range []string{"pod-a", "pod-b", "pod-c"} {
		d.AddEvent(writeForPod(pod, 1))
	}
	d.Finish()
	return d
}

func TestAMultiPodReportStopsWhenTheRunsBudgetIsSpent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := diagnosisByPod(ctx, multiPodDiagnosis())
	if n := strings.Count(got, reportOutOfTimeNote); n != 3 {
		t.Fatalf("%d pods say they ran out of time, want all 3:\n%s", n, got)
	}
	if strings.Contains(got, "Summary") {
		t.Fatalf("a pod was diagnosed after the budget was spent:\n%s", got)
	}
}

func TestASinglePodReportStopsWhenTheRunsBudgetIsSpent(t *testing.T) {
	d := diagnose.NewDiagnosticianWithThresholds(errorRateThreshold, rttSpikeThreshold, fsSlowThreshold)
	d.AddEvent(writeForPod("pod-a", 1))
	d.Finish()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := diagnosisByPod(ctx, d); !strings.HasPrefix(got, "Report generation cancelled") {
		t.Fatalf("report = %q, want it cancelled", got)
	}
}

func TestAMultiPodReportWithTimeDiagnosesEveryPod(t *testing.T) {
	got := generateDiagnoseReportBefore(multiPodDiagnosis(), time.Now().Add(time.Hour))
	if strings.Contains(got, reportOutOfTimeNote) {
		t.Fatalf("a pod ran out of time with an hour to spare:\n%s", got)
	}
	for _, pod := range []string{"pod-a", "pod-b", "pod-c"} {
		if !strings.Contains(got, "Diagnosis: ns/"+pod) {
			t.Fatalf("no section for %s:\n%s", pod, got)
		}
	}
}
