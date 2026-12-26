package inspect

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func utilizationSeries(container, resource string, pct float64) *dto.Metric {
	return gauge(pct,
		label("namespace", "shop"),
		label("workload", "checkout"),
		label("workload_kind", "Deployment"),
		label("container", container),
		label("resource", resource))
}

func TestAPodWatchedAtItsOwnAndItsContainersCgroupRaisesEachResourceOnce(t *testing.T) {
	got := evalOnce(t, saturationRule(), nil, []*dto.MetricFamily{gaugeFamily(familyUtilization,
		utilizationSeries("unknown", "cpu", 100),
		utilizationSeries("app", "cpu", 100),
		utilizationSeries("unknown", "memory", 91),
		utilizationSeries("app", "memory", 91),
	)}, time.Minute)
	if len(got) != 2 {
		t.Fatalf("got %d issues, want one for cpu and one for memory: %+v", len(got), got)
	}
	for _, issue := range got {
		if issue.Subject.Container != "app" {
			t.Errorf("%s issue names container %q, want the named container on a tie", issue.Subject.Resource, issue.Subject.Container)
		}
	}
	if got[0].Subject.Resource != "cpu" || got[1].Subject.Resource != "memory" {
		t.Errorf("issues out of order: %s, %s", got[0].Subject.Resource, got[1].Subject.Resource)
	}
}

func TestTheHighestSeriesOfAResourceDecidesItsIssue(t *testing.T) {
	got := evalOnce(t, saturationRule(), nil, []*dto.MetricFamily{gaugeFamily(familyUtilization,
		utilizationSeries("sidecar", "memory", 70),
		utilizationSeries("unknown", "memory", 96),
		utilizationSeries("app", "memory", 85),
	)}, time.Minute)
	if len(got) != 1 {
		t.Fatalf("got %d issues, want one for memory", len(got))
	}
	if got[0].Subject.Container != "unknown" || got[0].Evidence[0].Value != 96 {
		t.Errorf("issue = %s at %v, want the pod-level 96%%", got[0].Subject.Container, got[0].Evidence[0].Value)
	}
}

func TestSeriesOfOnePodTradingPlacesAreOneIssue(t *testing.T) {
	gatherer, seen := &fixedGatherer{}, &recorder{}
	clock := time.Date(2026, 12, 26, 11, 24, 0, 0, time.UTC)
	engine, err := New(Options{
		Gatherer: gatherer, Registerer: prometheus.NewRegistry(), Rules: []Rule{saturationRule()},
		Observer: seen, Now: func() time.Time { return clock },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		pod, container := 97.0, 97.0
		if i%2 == 1 {
			container = 96
		}
		gatherer.families = []*dto.MetricFamily{gaugeFamily(familyUtilization,
			utilizationSeries("app", "memory", container), utilizationSeries("unknown", "memory", pod))}
		if _, err := engine.Evaluate(); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(30 * time.Second)
	}
	if len(seen.activated) != 1 || len(seen.cleared) != 0 {
		t.Errorf("a pod held at its limit was reported %d times and cleared %d times, want once and never", len(seen.activated), len(seen.cleared))
	}
}
