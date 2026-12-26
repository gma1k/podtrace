package agent

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/config"
)

func TestIssueEventsAreBudgetedWithAlertingOff(t *testing.T) {
	originalEnabled, originalAlerts, originalLimit := config.InspectionsEnabled, config.InspectionsAlerts, config.AlertRateLimitPerMinute
	config.InspectionsEnabled, config.InspectionsAlerts, config.AlertRateLimitPerMinute = true, true, 2
	t.Cleanup(func() {
		config.InspectionsEnabled, config.InspectionsAlerts, config.AlertRateLimitPerMinute = originalEnabled, originalAlerts, originalLimit
	})
	metrics, sink := NewMetrics(), &fakeEventSink{}
	alerter := newIssueAlerter(metrics, nil, sink, nil, logr.Discard())

	for i := 0; i < 25; i++ {
		alerter.IssueActivated(saturationIssue("checkout-abc"))
	}
	other := saturationIssue("invoice-abc")
	other.Subject.Namespace = "billing"
	alerter.IssueActivated(other)

	written := map[string]int{}
	for _, alert := range sink.sent {
		written[alert.Namespace]++
	}
	if written["shop"] != 10 || written["billing"] != 1 {
		t.Errorf("issue Events written = %v, want shop held at 10 and billing's one", written)
	}
	if got := testutil.ToFloat64(metrics.AlertsRateLimited.WithLabelValues(alerting.DropReasonEventIssueRateLimit)); got != 15 {
		t.Errorf("drops counted = %v, want 15", got)
	}
	if got := testutil.ToFloat64(metrics.IssueAlertUndelivered); got != 0 {
		t.Errorf("undelivered = %v, want 0: a budget drop is not a failed write", got)
	}
}

func TestAnAlerterWithoutABudgetStillWritesEvents(t *testing.T) {
	sink := &fakeEventSink{}
	alerter := &issueAlerter{events: sink, now: time.Now, logger: logr.Discard()}
	alerter.IssueActivated(saturationIssue("checkout-abc"))
	if len(sink.sent) != 1 {
		t.Errorf("Events written = %d, want 1", len(sink.sent))
	}
}
