package inspect

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
)

const podlessRuleID detector.ID = "test.podless"

func newPodResolutionHarness(t *testing.T, resolve func(namespace, workload string) string, subject detector.Subject) *harness {
	t.Helper()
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
			ID:  podlessRuleID,
			For: time.Minute,
			Eval: func(Window, Thresholds) []detector.Issue {
				return []detector.Issue{{ID: podlessRuleID, Severity: alerting.SeverityWarning, Subject: subject}}
			},
		}},
		Thresholds: Thresholds{HoldTimes: map[detector.ID]time.Duration{podlessRuleID: time.Minute}},
		Observer:   h.observer,
		ResolvePod: resolve,
		Now:        func() time.Time { return h.clock },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.engine = engine
	return h
}

func activateAfterHold(t *testing.T, h *harness) []detector.Issue {
	t.Helper()
	h.evaluate(t)
	h.advance(2 * time.Minute)
	return h.evaluate(t)
}

func TestAWorkloadIssueWhosePodResolvesIsNotUntriggerable(t *testing.T) {
	var asked []string
	h := newPodResolutionHarness(t, func(namespace, workload string) string {
		asked = append(asked, namespace+"/"+workload)
		return "web-7d9f-abcde"
	}, detector.Subject{Namespace: "shop", Workload: "web"})

	activated := activateAfterHold(t, h)

	if len(activated) != 1 || activated[0].Subject.Pod != "web-7d9f-abcde" {
		t.Fatalf("activated = %+v, want the issue carrying the resolved pod", activated)
	}
	if got := h.observer.activated; len(got) != 1 || got[0].Subject.Pod != "web-7d9f-abcde" {
		t.Errorf("observer saw %+v, want the resolved pod so it can start a session", got)
	}
	if len(asked) != 1 || asked[0] != "shop/web" {
		t.Errorf("resolver asked for %v, want shop/web once", asked)
	}
	if got := h.counterValue(t, "podtrace_inspections_untriggerable_total", nil); got != 0 {
		t.Errorf("untriggerable = %v, want 0 for an issue whose pod resolved", got)
	}
	for _, g := range h.activeGauges(t) {
		if g["pod"] != "" {
			t.Errorf("issue_active pod label = %q, want the rule's own empty subject so the series keeps its labels", g["pod"])
		}
	}
	if active := h.engine.Active(); len(active) != 1 || active[0].Subject.Pod != "" {
		t.Errorf("tracked issue = %+v, want the subject the rule reported", active)
	}
}

func TestAWorkloadIssueWithNoKnownPodIsUntriggerable(t *testing.T) {
	h := newPodResolutionHarness(t, func(string, string) string { return "" },
		detector.Subject{Namespace: "shop", Workload: "web"})

	activateAfterHold(t, h)

	if got := h.counterValue(t, "podtrace_inspections_untriggerable_total", nil); got != 1 {
		t.Errorf("untriggerable = %v, want 1 when no replica is known", got)
	}
}

func TestAnIssueThatAlreadyNamesAPodIsNotReResolved(t *testing.T) {
	resolved := 0
	h := newPodResolutionHarness(t, func(string, string) string { resolved++; return "other" },
		detector.Subject{Namespace: "shop", Workload: "web", Pod: "web-1"})

	activated := activateAfterHold(t, h)

	if resolved != 0 || len(activated) != 1 || activated[0].Subject.Pod != "web-1" {
		t.Errorf("resolved %d times, activated %+v; want the rule's own pod kept", resolved, activated)
	}
}

func TestANamespaceScopedIssueIsNotResolvedToAPod(t *testing.T) {
	resolved := 0
	h := newPodResolutionHarness(t, func(string, string) string { resolved++; return "x" },
		detector.Subject{Namespace: "shop"})

	activateAfterHold(t, h)

	if resolved != 0 {
		t.Errorf("resolver called %d times for an issue with no workload", resolved)
	}
	if got := h.counterValue(t, "podtrace_inspections_untriggerable_total", nil); got != 1 {
		t.Errorf("untriggerable = %v, want 1", got)
	}
}
