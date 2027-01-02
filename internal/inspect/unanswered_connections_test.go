package inspect

import (
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
)

func connectionsWithUnanswered(ok, failed, unanswered float64) []*dto.MetricFamily {
	return []*dto.MetricFamily{
		counterFamily(familyConnections,
			counter(ok, workloadLabels(label("transport", "tcp"), label("outcome", "ok"))...),
			counter(failed, workloadLabels(label("transport", "tcp"), label("outcome", "error"))...),
			counter(unanswered, workloadLabels(label("transport", "tcp"), label("outcome", "unanswered"))...),
		),
	}
}

func TestUnansweredAttemptsAreNotConnectionFailures(t *testing.T) {
	if got := evalOnce(t, connectionFailureRateRule(), nil, connectionsWithUnanswered(100, 0, 900), time.Minute); len(got) != 0 {
		t.Errorf("the losing side of an address race fired %v", got)
	}
}

func TestUnansweredAttemptsDoNotDiluteRealFailures(t *testing.T) {
	got := evalOnce(t, connectionFailureRateRule(), nil, connectionsWithUnanswered(50, 50, 900), time.Minute)
	if len(got) != 1 || !strings.Contains(got[0].Message, "50.0%") {
		t.Errorf("issues = %v, want one reading 50%%", got)
	}
}
