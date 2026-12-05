package agent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
)

func triggerLaneManager(t *testing.T, floor string, perNamespace int) (*alerting.Manager, client.Client) {
	t.Helper()
	origEnabled, origEvents, origLimit := config.AlertingEnabled, config.AlertEventsEnabled, config.AlertRateLimitPerMinute
	t.Cleanup(func() {
		config.AlertingEnabled, config.AlertEventsEnabled, config.AlertRateLimitPerMinute = origEnabled, origEvents, origLimit
	})
	config.AlertingEnabled, config.AlertEventsEnabled, config.AlertRateLimitPerMinute = true, true, perNamespace
	t.Setenv("PODTRACE_ALERT_MIN_SEVERITY", floor)

	kube := newFakeClient()
	manager := &alerting.Manager{}
	manager.EnsureEnabledWithSender(newAlertEventSender(kube))
	return manager, kube
}

func shutdownManager(t *testing.T, manager *alerting.Manager) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func issueEvents(t *testing.T, kube client.Client) []corev1.Event {
	t.Helper()
	var list corev1.EventList
	if err := kube.List(context.Background(), &list); err != nil {
		t.Fatalf("list events: %v", err)
	}
	var out []corev1.Event
	for _, ev := range list.Items {
		if ev.Annotations[alerting.AnnotationAlertSource] == alerting.AlertSourceIssue {
			out = append(out, ev)
		}
	}
	return out
}

func warningSaturationIssue() detector.Issue {
	issue := saturationIssue("checkout-abc")
	issue.Severity = alerting.SeverityWarning
	return issue
}

func TestAWarningIssueStillWritesItsTriggerEventAboveACriticalFloor(t *testing.T) {
	manager, kube := triggerLaneManager(t, "critical", 10)
	alerter := &issueAlerter{events: &fakeEventSink{}, manager: manager, now: time.Now, logger: logr.Discard()}

	alerter.IssueActivated(warningSaturationIssue())
	shutdownManager(t, manager)

	got := issueEvents(t, kube)
	if len(got) != 1 {
		t.Fatalf("issue trigger Events = %d, want 1: PODTRACE_ALERT_MIN_SEVERITY=critical silenced a schedule with minSeverity warning", len(got))
	}
	if sev := got[0].Annotations[alerting.AnnotationAlertSeverity]; sev != string(alerting.SeverityWarning) {
		t.Errorf("trigger Event severity = %q, want warning so the operator applies each schedule's own minSeverity", sev)
	}
}

func TestAnIssueActivationSurvivesItsNamespacesAlertStorm(t *testing.T) {
	manager, kube := triggerLaneManager(t, "warning", 2)
	metrics := NewMetrics()
	countRateLimitedAlerts(manager, metrics)
	alerter := &issueAlerter{events: &fakeEventSink{}, manager: manager, now: time.Now, logger: logr.Discard()}

	for i := 0; i < 6; i++ {
		manager.SendAlert(&alerting.Alert{
			Severity: alerting.SeverityWarning, Title: "resource limit threshold breached", Message: "m",
			Timestamp: time.Now(), Source: alerting.AlertSourceResourceMonitor,
			PodName: fmt.Sprintf("checkout-%d", i), Namespace: "shop",
		})
	}
	alerter.IssueActivated(warningSaturationIssue())
	shutdownManager(t, manager)

	if got := len(issueEvents(t, kube)); got != 1 {
		t.Errorf("issue trigger Events = %d, want 1: the namespace's own storm spent the budget and the one-shot activation was lost", got)
	}
	if got := testutil.ToFloat64(metrics.AlertsRateLimited.WithLabelValues(alerting.DropReasonEventNamespaceRateLimit)); got != 4 {
		t.Errorf("trigger-lane drops = %v, want 4 of 6 resource alerts over a budget of 2", got)
	}
}
