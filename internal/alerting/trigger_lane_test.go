package alerting

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
)

func issueActivation(namespace, pod string, severity AlertSeverity) *Alert {
	return &Alert{
		Severity:  severity,
		Title:     "Resource limit WARNING: " + namespace + "/checkout memory at 85% utilization",
		Message:   "memory saturation",
		Timestamp: time.Now(),
		Source:    AlertSourceIssue,
		ErrorCode: "resource.saturation",
		PodName:   pod,
		Namespace: namespace,
	}
}

func resourceStorm(namespace string, n int) []*Alert {
	alerts := make([]*Alert, 0, n)
	for i := 0; i < n; i++ {
		alerts = append(alerts, &Alert{
			Severity:  SeverityWarning,
			Title:     "resource limit threshold breached",
			Message:   "resource limit threshold breached",
			Timestamp: time.Now(),
			Source:    AlertSourceResourceMonitor,
			PodName:   fmt.Sprintf("pod-%d", i),
			Namespace: namespace,
		})
	}
	return alerts
}

type failingScopedSender struct{ *recordingSender }

func (failingScopedSender) NamespaceScoped() bool { return true }

func (f failingScopedSender) Send(ctx context.Context, alert *Alert) error {
	_ = f.recordingSender.Send(ctx, alert)
	return errors.New("api server unavailable")
}

func TestTheSeverityFloorDoesNotStopTriggerEvents(t *testing.T) {
	external := newRecordingSender("slack")
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, _ := limitedManager(t, 100, 100, external, events)
	t.Setenv("PODTRACE_ALERT_MIN_SEVERITY", "critical")

	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	drain(t, m)

	if got := events.count("shop"); got != 1 {
		t.Errorf("trigger Events = %d, want 1: a PodTraceSchedule with minSeverity warning never fires once Slack noise is cut", got)
	}
	if got := external.count("shop"); got != 0 {
		t.Errorf("external receivers got %d alerts below the configured floor, want 0", got)
	}
}

func TestTheSeverityFloorStillAppliesToExternalReceivers(t *testing.T) {
	external := newRecordingSender("slack")
	m, _ := limitedManager(t, 100, 100, external)
	t.Setenv("PODTRACE_ALERT_MIN_SEVERITY", "critical")

	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityCritical))
	drain(t, m)

	if got := external.count("shop"); got != 1 {
		t.Errorf("external receivers got %d alerts, want only the critical one", got)
	}
}

func TestANamespaceStormDoesNotSwallowAnIssueActivation(t *testing.T) {
	external := newRecordingSender("webhook")
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, drops := limitedManager(t, 3, 1000, external, events)

	for _, a := range resourceStorm("shop", 10) {
		m.SendAlert(a)
	}
	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	drain(t, m)

	if got := events.count("shop"); got != 4 {
		t.Errorf("trigger Events = %d, want the budget of 3 resource alerts plus the issue activation", got)
	}
	if got := external.count("shop"); got != 4 {
		t.Errorf("external receivers got %d alerts, want the budget of 3 resource alerts plus the issue activation Slack would otherwise never hear about", got)
	}
	if got := drops.count(DropReasonEventNamespaceRateLimit); got != 7 {
		t.Errorf("trigger-lane drops counted = %d, want 7", got)
	}
	if got := drops.count(DropReasonNamespaceRateLimit); got != 7 {
		t.Errorf("external-lane drops counted = %d, want 7", got)
	}
}

func TestAnIssueActivationStillRespectsTheNodeCeiling(t *testing.T) {
	external := newRecordingSender("webhook")
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, drops := limitedManager(t, 100, 1, external, events)

	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityCritical))
	m.SendAlert(issueActivation("billing", "invoice-abc", SeverityCritical))
	drain(t, m)

	if got := external.count("shop") + external.count("billing"); got != 1 {
		t.Errorf("external receivers got %d issue alerts, want the node ceiling of 1", got)
	}
	if got := drops.count(DropReasonNodeRateLimit); got != 1 {
		t.Errorf("node drops counted = %d, want 1", got)
	}
	if got := events.count("shop") + events.count("billing"); got != 2 {
		t.Errorf("trigger Events = %d, want both: the node ceiling never applies to them", got)
	}
}

func TestAnIssueActivationIsStillDeduplicatedOnTheTriggerLane(t *testing.T) {
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, _ := limitedManager(t, 0, 0, events)

	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	drain(t, m)

	if got := events.count("shop"); got != 1 {
		t.Errorf("trigger Events = %d, want 1 inside one dedup window", got)
	}
}

func TestTheTriggerLaneSkipsAnAlertWithoutAPod(t *testing.T) {
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	external := newRecordingSender("webhook")
	m, drops := limitedManager(t, 1, 100, external, events)

	m.SendAlert(&Alert{Severity: SeverityWarning, Title: "exporter failure", Message: "m", Timestamp: time.Now(), Source: "exporter", Namespace: "shop"})
	m.SendAlert(&Alert{Severity: SeverityWarning, Title: "agent log", Message: "m", Timestamp: time.Now(), Source: AlertSourceLogger})
	m.SendAlert(resourceStorm("shop", 1)[0])
	drain(t, m)

	if got := events.count("shop") + events.count(""); got != 1 {
		t.Errorf("trigger Events = %d, want only the alert that names a pod", got)
	}
	if got := drops.count(DropReasonEventNamespaceRateLimit); got != 0 {
		t.Errorf("pod-less alerts spent the trigger budget: %d drops", got)
	}
}

func TestEachLaneForgetsOnlyItsOwnFailedDelivery(t *testing.T) {
	external := newRecordingSender("webhook")
	events := failingScopedSender{newRecordingSender("kubernetes-event")}
	m, _ := limitedManager(t, 100, 100, external, events)

	alert := issueActivation("shop", "checkout-abc", SeverityCritical)
	m.SendAlert(alert)
	drain(t, m)

	if !m.eventDeduplicator.ShouldSend(alert) {
		t.Error("a failed trigger Event kept its dedup record, so the next activation could not start a session")
	}
	if m.deduplicator.ShouldSend(alert) {
		t.Error("the trigger lane's failure cleared the external lane's dedup record, so Slack would be paged again")
	}
}

func TestATriggerLaneDropDoesNotSuppressTheNextOccurrence(t *testing.T) {
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m, _ := limitedManager(t, 0, 100, events)

	alert := resourceStorm("shop", 1)[0]
	m.SendAlert(alert)
	if !m.eventDeduplicator.ShouldSend(alert) {
		t.Error("a rate-limited trigger kept its dedup record")
	}
	drain(t, m)
}

func TestAddingAnEventSinkToARunningManagerOpensTheTriggerLane(t *testing.T) {
	origEnabled := config.AlertingEnabled
	t.Cleanup(func() { config.AlertingEnabled = origEnabled })
	config.AlertingEnabled = true
	events := scopedRecordingSender{newRecordingSender("kubernetes-event")}
	m := &Manager{enabled: true, stopCh: make(chan struct{})}
	m.AddSender(events)

	m.SendAlert(issueActivation("shop", "checkout-abc", SeverityWarning))
	drain(t, m)

	if got := events.count("shop"); got != 1 {
		t.Errorf("trigger Events = %d, want 1", got)
	}
}

func TestAnExternalOnlyManagerHasNoTriggerLane(t *testing.T) {
	m := &Manager{enabled: true}
	m.AddSender(newRecordingSender("webhook"))
	if m.eventDeduplicator != nil || m.eventRateLimiter != nil {
		t.Error("a manager with no namespace-scoped sender built trigger-lane state it never uses")
	}
}

func TestTheCleanupLoopReapsTheTriggerLane(t *testing.T) {
	m := &Manager{
		enabled:           true,
		deduplicator:      NewAlertDeduplicator(10 * time.Minute),
		rateLimiter:       NewNamespaceRateLimiter(1000),
		eventDeduplicator: NewAlertDeduplicator(10 * time.Minute),
		eventRateLimiter:  NewNamespaceRateLimiterWithWindow(1000, time.Millisecond),
		stopCh:            make(chan struct{}),
		cleanupTicker:     time.NewTicker(time.Millisecond),
	}
	m.eventDeduplicator.seenAlerts["stale"] = time.Now().Add(-24 * time.Hour)
	m.eventRateLimiter.Allow("gone")
	m.wg.Add(1)
	go m.cleanupLoop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.eventDeduplicator.mu.RLock()
		_, dedupLeft := m.eventDeduplicator.seenAlerts["stale"]
		m.eventDeduplicator.mu.RUnlock()
		m.eventRateLimiter.mu.Lock()
		limiterLeft := len(m.eventRateLimiter.limiters)
		m.eventRateLimiter.mu.Unlock()
		if !dedupLeft && limiterLeft == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	drain(t, m)

	if _, ok := m.eventDeduplicator.seenAlerts["stale"]; ok {
		t.Error("the trigger lane's dedup map is never reaped")
	}
	if got := len(m.eventRateLimiter.limiters); got != 0 {
		t.Errorf("the trigger lane's namespace limiters are never reaped: %d left", got)
	}
}

func TestANodeLimitedAlertDoesNotSpendItsNamespaceBudget(t *testing.T) {
	external := newRecordingSender("webhook")
	m, drops := limitedManager(t, 1, 1, external)
	m.nodeRateLimiter = NewRateLimiterWithWindow(1, 50*time.Millisecond)

	m.SendAlert(resourceStorm("tenant-b", 1)[0])
	quiet := resourceStorm("tenant-a", 2)
	m.SendAlert(quiet[0])
	time.Sleep(80 * time.Millisecond)
	m.SendAlert(quiet[1])
	drain(t, m)

	if got := external.count("tenant-a"); got != 1 {
		t.Errorf("tenant-a delivered %d alerts, want 1: its only budget was spent on an alert another tenant's storm kept off the node", got)
	}
	if got := drops.count(DropReasonNodeRateLimit); got != 1 {
		t.Errorf("node drops counted = %d, want 1", got)
	}
	if got := drops.count(DropReasonNamespaceRateLimit); got != 0 {
		t.Errorf("namespace drops counted = %d, want 0", got)
	}
}

func TestRecurringAlertsLeaveRoomForAnIssueActivation(t *testing.T) {
	external := newRecordingSender("webhook")
	m, drops := limitedManager(t, 100, 10, external)

	for _, a := range resourceStorm("shop", 10) {
		m.SendAlert(a)
	}
	m.SendAlert(issueActivation("billing", "invoice-abc", SeverityFatal))
	drain(t, m)

	if got := external.count("shop"); got != 9 {
		t.Errorf("external receivers got %d recurring alerts, want 9 with the last tenth kept free", got)
	}
	if got := external.count("billing"); got != 1 {
		t.Error("the issue activation found the node ceiling full of recurring alerts and was lost for good")
	}
	if got := drops.count(DropReasonNodeRateLimit); got != 1 {
		t.Errorf("node drops counted = %d, want only the tenth recurring alert", got)
	}
}

func TestANodeCeilingBelowTenReservesNothing(t *testing.T) {
	external := newRecordingSender("webhook")
	m, _ := limitedManager(t, 100, 9, external)

	for _, a := range resourceStorm("shop", 9) {
		m.SendAlert(a)
	}
	drain(t, m)

	if got := external.count("shop"); got != 9 {
		t.Errorf("external receivers got %d alerts, want the whole ceiling of 9", got)
	}
}

func TestRefundingANamespaceWithNoBudgetIsHarmless(t *testing.T) {
	limiter := NewNamespaceRateLimiter(1)
	limiter.Refund("never-seen")
	if limiter.namespaces() != 0 {
		t.Error("a refund created budget state for a namespace that never sent an alert")
	}
	limiter.Allow("shop")
	limiter.Refund("shop")
	limiter.Refund("shop")
	if !limiter.Allow("shop") {
		t.Error("a refunded admission was not given back")
	}
	if limiter.Allow("shop") {
		t.Error("refunding twice gave back more than was spent")
	}
}
