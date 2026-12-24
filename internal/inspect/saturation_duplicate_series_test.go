package inspect

import (
	"testing"
	"time"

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
