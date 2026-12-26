package alerting

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func issueFlood(namespace string, n int) []*Alert {
	alerts := make([]*Alert, 0, n)
	for i := 0; i < n; i++ {
		alert := issueActivation(namespace, fmt.Sprintf("pod-%d", i), SeverityWarning)
		alert.Title = fmt.Sprintf("%s at %d%% utilization", alert.Title, i)
		alerts = append(alerts, alert)
	}
	return alerts
}

func sendAll(m *Manager, alerts []*Alert) {
	for _, alert := range alerts {
		m.SendAlert(alert)
	}
}

func TestOneNamespacesIssueFloodLeavesRoomForAnothers(t *testing.T) {
	external := newRecordingSender("webhook")
	m, drops := limitedManager(t, 10, 60, external)

	sendAll(m, issueFlood("tenant-a", 60))
	m.SendAlert(issueActivation("tenant-b", "victim", SeverityCritical))
	sendAll(m, resourceStorm("tenant-c", 1))
	drain(t, m)

	if got := external.count("tenant-a"); got != 30 {
		t.Errorf("tenant-a delivered %d issue alerts, want half the ceiling", got)
	}
	if got := external.count("tenant-b"); got != 1 {
		t.Errorf("tenant-b delivered %d issue alerts, want its one-shot activation despite tenant-a's flood", got)
	}
	if got := external.count("tenant-c"); got != 1 {
		t.Errorf("tenant-c delivered %d recurring alerts, want 1", got)
	}
	if got := drops.count(DropReasonIssueNodeShare); got != 30 {
		t.Errorf("share drops counted = %d, want 30", got)
	}
	if got := drops.count(DropReasonNodeRateLimit); got != 0 {
		t.Errorf("node drops counted = %d, want 0 while the ceiling has room", got)
	}
}

func TestAnIssueOverItsNodeShareIsForgottenByTheDeduplicator(t *testing.T) {
	external := newRecordingSender("webhook")
	m, _ := limitedManager(t, 10, 2, external)
	flood := issueFlood("tenant-a", 2)
	sendAll(m, flood)
	drain(t, m)

	if got := external.count("tenant-a"); got != 1 {
		t.Fatalf("tenant-a delivered %d issue alerts, want 1 of a ceiling of 2", got)
	}
	if !m.deduplicator.ShouldSend(flood[1]) {
		t.Error("an issue held back by its namespace's share kept its dedup record, so its next activation would be silenced")
	}
}

func TestRecurringAlertsDoNotCountTowardsAnIssueShare(t *testing.T) {
	external := newRecordingSender("webhook")
	m, _ := limitedManager(t, 100, 20, external)

	sendAll(m, resourceStorm("shop", 18))
	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityCritical))
	drain(t, m)

	if got := external.count("shop"); got != 19 {
		t.Errorf("shop delivered %d alerts, want its 18 recurring ones and the issue", got)
	}
}

func TestIssueTriggerEventsHaveTheirOwnNamespaceBudget(t *testing.T) {
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, drops := limitedManager(t, 10, 60, events)

	sendAll(m, issueFlood("tenant-a", 500))
	m.SendAlert(issueActivation("tenant-b", "victim", SeverityCritical))
	drain(t, m)

	if got := events.count("tenant-a"); got != 50 {
		t.Errorf("tenant-a wrote %d issue trigger Events, want five times its budget of 10", got)
	}
	if got := events.count("tenant-b"); got != 1 {
		t.Errorf("tenant-b wrote %d issue trigger Events, want 1", got)
	}
	if got := drops.count(DropReasonEventIssueRateLimit); got != 450 {
		t.Errorf("issue Event drops counted = %d, want 450", got)
	}
	if got := drops.count(DropReasonEventNamespaceRateLimit); got != 0 {
		t.Errorf("recurring Event drops counted = %d, want 0", got)
	}
}

func TestAnIssueOverItsEventBudgetIsForgottenByTheDeduplicator(t *testing.T) {
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, _ := limitedManager(t, 1, 60, events)
	flood := issueFlood("tenant-a", 6)
	sendAll(m, flood)
	drain(t, m)

	if !m.eventDeduplicator.ShouldSend(flood[5]) {
		t.Error("an issue Event over the budget kept its dedup record")
	}
}

func TestIssueSharesHalveWhatIsLeft(t *testing.T) {
	limiter := NewRateLimiter(60)
	now := time.Unix(1000, 0)
	for i, want := range []int{30, 15, 8, 4, 2, 1, 0} {
		admitted := 0
		for limiter.allowSharingAt(now, fmt.Sprintf("tenant-%d", i)) == shareAdmitted {
			admitted++
		}
		if admitted != want {
			t.Errorf("flooding namespace %d got %d places, want %d", i, admitted, want)
		}
	}
	if got := limiter.allowSharingAt(now, "late"); got != shareCeilingFull {
		t.Errorf("verdict on a full ceiling = %v, want shareCeilingFull", got)
	}
	if got := limiter.allowSharingAt(now.Add(2*time.Minute), "late"); got != shareAdmitted {
		t.Errorf("verdict after the window passed = %v, want shareAdmitted", got)
	}
}

func TestAnUnusedNamespaceLimiterIsDroppedWithoutACleanupCall(t *testing.T) {
	limiter := NewNamespaceRateLimiterWithWindow(5, time.Minute)
	now := time.Unix(1000, 0)
	for i := 0; i < 100; i++ {
		limiter.allowAt(fmt.Sprintf("ns-%d", i), now)
		now = now.Add(2 * time.Minute)
	}
	if got := limiter.namespaces(); got != 1 {
		t.Errorf("limiter holds %d namespaces, want only the live one", got)
	}
}

func TestACleanupNeverGivesANamespaceAnExtraAdmission(t *testing.T) {
	for i := 0; i < 2000; i++ {
		limiter := NewNamespaceRateLimiter(1)
		start, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			<-start
			limiter.Cleanup()
		}()
		close(start)
		limiter.Allow("shop")
		<-done
		if limiter.Allow("shop") {
			t.Fatal("a cleanup between lookup and admission lost the admission")
		}
	}
}

func TestTheIssueEventBudgetSurvivesExtremeSettings(t *testing.T) {
	for recurring, want := range map[int]int{-1: 5, 0: 5, 1: 5, 10: 50, 10000: 50000} {
		if got := NewIssueEventRateLimiter(recurring).limit; got != want {
			t.Errorf("issue Event budget for %d = %d, want %d", recurring, got, want)
		}
	}
	if got := NewIssueEventRateLimiter(math.MaxInt).limit; got <= 0 {
		t.Errorf("issue Event budget overflowed to %d", got)
	}
}
