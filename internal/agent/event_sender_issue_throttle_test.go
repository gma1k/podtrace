package agent

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"

	"github.com/gma1k/podtrace/internal/alerting"
)

func issueAlert(id string) *alerting.Alert {
	return &alerting.Alert{
		Severity:  alerting.SeverityWarning,
		Source:    alerting.AlertSourceIssue,
		Title:     id + " on resolver",
		ErrorCode: id,
		PodName:   "resolver",
		Namespace: "shop",
		Context:   map[string]interface{}{"workload": "resolver"},
	}
}

func TestTwoIssuesOnOnePodEachGetTheirEvent(t *testing.T) {
	c := newFakeClient()
	s := newAlertEventSender(c)
	s.nowFn = func() time.Time { return time.Date(2026, 10, 7, 9, 0, 0, 0, time.UTC) }

	for _, id := range []string{"dns.failure_rate", "dns.slow_lookup_rate", "dns.failure_rate"} {
		if err := s.Send(context.Background(), issueAlert(id)); err != nil {
			t.Fatal(err)
		}
	}

	var list corev1.EventList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range list.Items {
		got[e.Annotations[alerting.AnnotationIssueID]]++
	}
	if got["dns.failure_rate"] != 1 || got["dns.slow_lookup_rate"] != 1 {
		t.Errorf("events by issue %v: a second issue activating on the same pod lost its Event, "+
			"so no schedule selecting it starts a session", got)
	}
}

func saturationAlert(resource string) *alerting.Alert {
	a := issueAlert("resource.saturation")
	a.Title = "Resource limit " + resource + " on resolver"
	a.Context["resource"] = resource
	return a
}

func TestSaturationOfTwoResourcesOnOnePodEachGetTheirEvent(t *testing.T) {
	c := newFakeClient()
	metrics := NewMetrics()
	s := newAlertEventSender(c).countThrottledIn(metrics)
	s.nowFn = func() time.Time { return time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC) }

	for _, resource := range []string{"cpu", "memory", "cpu"} {
		if err := s.Send(context.Background(), saturationAlert(resource)); err != nil {
			t.Fatal(err)
		}
	}

	var list corev1.EventList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("wrote %d Events, want one for cpu and one for memory", len(list.Items))
	}
	if got := testutil.ToFloat64(metrics.AlertsRateLimited.WithLabelValues(alertDropEventDuplicate)); got != 1 {
		t.Fatalf("event_duplicate = %v, want the repeated cpu alert counted once", got)
	}
}

func TestAContainerlessAlertKeepsItsThrottleWithoutContext(t *testing.T) {
	s := newAlertEventSender(newFakeClient())
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	a := &alerting.Alert{Severity: alerting.SeverityWarning, Source: "tracer", Namespace: "shop", PodName: "api", ErrorCode: "x"}
	if s.throttledDuplicate(a, now) || !s.throttledDuplicate(a, now) {
		t.Fatal("an alert with no context was not throttled on its repeat")
	}
	if got := contextText(map[string]interface{}{"resource": nil}, "resource"); got != "" {
		t.Fatalf("contextText of a nil value = %q", got)
	}
	unset := newAlertEventSender(newFakeClient()).countThrottledIn(nil)
	if unset.throttled != nil {
		t.Fatal("a sender without metrics got a counter")
	}
}
