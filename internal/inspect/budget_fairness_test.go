package inspect

import (
	"strconv"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
)

const fairnessRuleID detector.ID = "test.fairness"

type firingSet struct {
	issues []detector.Issue
}

func (f *firingSet) fire(namespace string, count int, severity alerting.AlertSeverity) {
	for i := 0; i < count; i++ {
		f.issues = append(f.issues, detector.Issue{
			ID:       fairnessRuleID,
			Severity: severity,
			Subject:  detector.Subject{Namespace: namespace, Workload: "w" + strconv.Itoa(len(f.issues)), Pod: "p"},
		})
	}
}

func (f *firingSet) stop(namespace string) {
	kept := f.issues[:0]
	for _, issue := range f.issues {
		if issue.Subject.Namespace != namespace {
			kept = append(kept, issue)
		}
	}
	f.issues = kept
}

func newFairnessHarness(t *testing.T, budget int) (*harness, *firingSet) {
	t.Helper()
	firing := &firingSet{}
	h := &harness{
		gatherer: &fixedGatherer{},
		registry: prometheus.NewRegistry(),
		observer: &recorder{},
		clock:    time.Now(),
	}
	engine, err := New(Options{
		Gatherer:   h.gatherer,
		Registerer: h.registry,
		Rules: []Rule{{
			ID:  fairnessRuleID,
			For: time.Minute,
			Eval: func(Window, Thresholds) []detector.Issue {
				return append([]detector.Issue(nil), firing.issues...)
			},
		}},
		Thresholds: Thresholds{HoldTimes: map[detector.ID]time.Duration{fairnessRuleID: time.Minute}},
		Observer:   h.observer,
		Budget:     budget,
		Now:        func() time.Time { return h.clock },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.engine = engine
	return h, firing
}

func activeByNamespace(h *harness) map[string]int {
	out := map[string]int{}
	for _, issue := range h.engine.Active() {
		out[issue.Subject.Namespace]++
	}
	return out
}

func TestANamespaceBelowItsShareTakesAPlaceFromTheOneAboveIt(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("hog", 3, alerting.SeverityCritical)
	firing.fire("hog", 1, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	if got := len(h.evaluate(t)); got != 4 {
		t.Fatalf("precondition: activated %d, want the hog's 4", got)
	}

	firing.fire("quiet", 1, alerting.SeverityCritical)
	h.evaluate(t)
	h.advance(time.Minute)
	activated := h.evaluate(t)
	if len(activated) != 1 || activated[0].Subject.Namespace != "quiet" {
		t.Fatalf("activated = %+v, want the quiet namespace's issue", activated)
	}
	if got := activeByNamespace(h); got["hog"] != 3 || got["quiet"] != 1 {
		t.Fatalf("active = %v, want hog 3 and quiet 1", got)
	}
	for _, issue := range h.engine.Active() {
		if issue.Subject.Namespace == "hog" && issue.Severity == alerting.SeverityWarning {
			t.Fatal("the least severe hog issue is still tracked, want it evicted first")
		}
	}
	if cleared := h.observer.cleared; len(cleared) != 0 {
		t.Fatalf("cleared = %+v, want an evicted issue that still fires not reported as recovered", cleared)
	}
	if got := h.counterValue(t, "podtrace_inspections_transitions_total", map[string]string{"transition": "evicted"}); got != 1 {
		t.Fatalf("evicted transitions = %v, want 1", got)
	}
	if got := len(h.activeGauges(t)); got != 4 {
		t.Fatalf("active gauges = %d, want the evicted issue's series withdrawn", got)
	}
}

func TestAnEvictedIssueStaysOutWhileItsNamespaceHoldsItsShare(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("hog", 4, alerting.SeverityCritical)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	firing.fire("quiet", 1, alerting.SeverityCritical)
	h.evaluate(t)
	dropped := h.counterValue(t, "podtrace_inspections_dropped_total", nil)

	for i := 0; i < 3; i++ {
		h.advance(time.Minute)
		for _, issue := range h.evaluate(t) {
			if issue.Subject.Namespace == "hog" {
				t.Fatalf("pass %d re-activated the evicted hog issue %+v", i, issue)
			}
		}
	}
	if got := h.counterValue(t, "podtrace_inspections_dropped_total", nil); got != dropped+3 {
		t.Fatalf("dropped = %v, want the evicted issue refused once per pass after %v", got, dropped)
	}

	firing.stop("quiet")
	h.evaluate(t)
	h.advance(time.Minute)
	if got := activeByNamespace(h); got["hog"] != 3 {
		t.Fatalf("precondition: active = %v", got)
	}
	if got := len(h.evaluate(t)); got != 0 {
		t.Fatalf("activated %d once the quiet namespace cleared, want no second alert for an issue that never stopped", got)
	}
	if got := activeByNamespace(h); got["hog"] != 4 {
		t.Fatalf("active = %v, want the evicted hog issue tracked again", got)
	}
	if got := h.counterValue(t, "podtrace_inspections_transitions_total", map[string]string{"transition": "readmitted"}); got != 1 {
		t.Fatalf("readmitted transitions = %v, want 1", got)
	}
}

func TestAPendingIssueIsEvictedBeforeAnActiveOne(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("hog", 3, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	firing.fire("hog", 1, alerting.SeverityCritical)
	h.evaluate(t)

	firing.fire("quiet", 1, alerting.SeverityWarning)
	h.evaluate(t)
	if got := activeByNamespace(h); got["hog"] != 3 {
		t.Fatalf("active = %v, want the hog's 3 active issues kept", got)
	}
	if got := h.counterValue(t, "podtrace_inspections_transitions_total", map[string]string{"transition": "evicted"}); got != 0 {
		t.Fatalf("evicted transitions = %v, want only a pending issue given up", got)
	}
	h.advance(time.Minute)
	activated := h.evaluate(t)
	if len(activated) != 1 || activated[0].Subject.Namespace != "quiet" {
		t.Fatalf("activated = %+v, want the quiet namespace's issue", activated)
	}
}

func TestTheMostRecentPendingIssueIsEvictedFirst(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("hog", 2, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(30 * time.Second)
	firing.fire("hog", 2, alerting.SeverityWarning)
	h.evaluate(t)

	firing.fire("a", 1, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(30 * time.Second)
	activated := h.evaluate(t)
	if got := len(activated); got != 2 {
		t.Fatalf("activated %d, want the two oldest hog issues to have kept their hold time", got)
	}
	for _, issue := range activated {
		if issue.Subject.Workload != "w0" && issue.Subject.Workload != "w1" {
			t.Fatalf("activated %+v, want only the oldest hog issues", issue)
		}
	}
}

func TestNewIssuesAreTakenOneNamespaceAtATime(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("a-first", 10, alerting.SeverityWarning)
	firing.fire("z-last", 2, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	if got := activeByNamespace(h); got["a-first"] != 2 || got["z-last"] != 2 {
		t.Fatalf("active = %v, want the budget split 2 and 2", got)
	}
}

func TestANamespaceAtItsShareCannotEvict(t *testing.T) {
	h, firing := newFairnessHarness(t, 2)
	firing.fire("a", 1, alerting.SeverityWarning)
	firing.fire("b", 1, alerting.SeverityWarning)
	h.evaluate(t)
	firing.fire("c", 1, alerting.SeverityCritical)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	if got := activeByNamespace(h); got["a"] != 1 || got["b"] != 1 || got["c"] != 0 {
		t.Fatalf("active = %v, want no namespace over its share to take from", got)
	}
	if got := h.counterValue(t, "podtrace_inspections_dropped_total", nil); got != 2 {
		t.Fatalf("dropped = %v, want c refused on both passes", got)
	}
}

func TestEqualNamespacesOverTheirShareLoseInNameOrder(t *testing.T) {
	h, firing := newFairnessHarness(t, 4)
	firing.fire("b", 2, alerting.SeverityWarning)
	firing.fire("a", 2, alerting.SeverityWarning)
	h.evaluate(t)
	firing.fire("c", 1, alerting.SeverityWarning)
	h.evaluate(t)
	h.advance(time.Minute)
	h.evaluate(t)
	if got := activeByNamespace(h); got["a"] != 1 || got["b"] != 2 || got["c"] != 1 {
		t.Fatalf("active = %v, want a to give up a place before b", got)
	}
}
