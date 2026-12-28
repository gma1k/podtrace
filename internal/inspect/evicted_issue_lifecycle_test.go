package inspect

import (
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
)

func evictOneHogIssue(t *testing.T) (*harness, *firingSet) {
	t.Helper()
	h, firing := newFairnessHarness(t, 2)
	firing.fire("hog", 2, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	firing.fire("quiet", 1, alerting.SeverityWarning)
	h.evaluate(t)
	if len(h.observer.evicted) != 1 || h.observer.evicted[0].Subject.Namespace != "hog" {
		t.Fatalf("evicted = %+v, want one hog issue reported", h.observer.evicted)
	}
	return h, firing
}

func TestAnEvictedIssueIsReportedClearedOnceItStopsFiring(t *testing.T) {
	h, firing := evictOneHogIssue(t)
	if len(h.observer.cleared) != 0 {
		t.Fatalf("cleared = %+v while still firing", h.observer.cleared)
	}
	firing.stop("hog")
	h.evaluate(t)
	h.evaluate(t)
	if got := len(h.observer.cleared); got != 2 {
		t.Fatalf("cleared %d issues, want the tracked and the evicted one, each once", got)
	}
	if len(h.engine.evicted) != 0 {
		t.Fatalf("evicted issues kept after they cleared: %+v", h.engine.evicted)
	}
}

func readmit(t *testing.T, severity alerting.AlertSeverity) (*harness, []detector.Issue, time.Time) {
	t.Helper()
	h, firing := evictOneHogIssue(t)
	key := h.observer.evicted[0].Key()
	since := h.engine.evicted[key].since
	firing.stop("quiet")
	for i := range firing.issues {
		if firing.issues[i].Key() == key {
			firing.issues[i].Severity = severity
		}
	}
	h.evaluate(t)
	h.advance(time.Minute)
	activated := h.evaluate(t)
	if len(h.engine.evicted) != 0 {
		t.Fatalf("a readmitted issue is still kept as evicted")
	}
	if got := h.engine.since[key]; !got.Equal(since) {
		t.Errorf("since = %v, want the first activation %v", got, since)
	}
	return h, activated, since
}

func TestAReadmittedIssueAlertsOnlyWhenItGotWorse(t *testing.T) {
	if _, activated, _ := readmit(t, alerting.SeverityWarning); len(activated) != 0 {
		t.Errorf("an issue as severe as before alerted again: %+v", activated)
	}
	h, activated, _ := readmit(t, alerting.SeverityCritical)
	if len(activated) != 1 || activated[0].Severity != alerting.SeverityCritical {
		t.Errorf("activated = %+v, want the escalation reported", activated)
	}
	if got := h.counterValue(t, "podtrace_inspections_transitions_total", map[string]string{"transition": "escalated"}); got != 1 {
		t.Errorf("escalated transitions = %v, want 1", got)
	}
}

func TestEvictedIssuesKeptAreBounded(t *testing.T) {
	h, firing := newFairnessHarness(t, 2)
	firing.fire("hog", 2, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	h.engine.evicted["x"], h.engine.evicted["y"] = evictedIssue{}, evictedIssue{}
	firing.fire("quiet", 1, alerting.SeverityWarning)
	h.engine.mu.Lock()
	current := map[string]detector.Issue{}
	for _, issue := range firing.issues {
		current[issue.Key()] = issue
	}
	evicted := h.engine.admit(current, h.clock)
	h.engine.mu.Unlock()
	if len(evicted) != 1 || len(h.engine.evicted) != 2 {
		t.Fatalf("evicted %d and kept %d, want 1 reported and no more than the budget kept", len(evicted), len(h.engine.evicted))
	}
}
