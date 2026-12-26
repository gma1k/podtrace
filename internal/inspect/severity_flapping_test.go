package inspect

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
)

type severityStepper struct {
	t      *testing.T
	script *scripted
	engine *Engine
	clock  time.Time
}

func newSeverityStepper(t *testing.T, hold time.Duration) *severityStepper {
	t.Helper()
	s := &severityStepper{t: t, script: newScripted(), clock: time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)}
	rule := s.script.rule()
	rule.For = hold
	engine, err := New(Options{
		Gatherer:   &fixedGatherer{},
		Registerer: prometheus.NewRegistry(),
		Rules:      []Rule{rule},
		Now:        func() time.Time { return s.clock },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.engine = engine
	return s
}

func (s *severityStepper) reported(severities ...alerting.AlertSeverity) int {
	s.t.Helper()
	total := 0
	for _, severity := range severities {
		s.script.set(severity, string(severity))
		s.clock = s.clock.Add(30 * time.Second)
		activated, err := s.engine.Evaluate()
		if err != nil {
			s.t.Fatal(err)
		}
		total += len(activated)
	}
	return total
}

const (
	warning  = alerting.SeverityWarning
	critical = alerting.SeverityCritical
	fatal    = alerting.SeverityFatal
)

func TestASeveritySwingIsReportedOnce(t *testing.T) {
	s := newSeverityStepper(t, time.Minute)
	if got := s.reported(warning, warning, warning, critical); got != 2 {
		t.Fatalf("reported %d times, want the activation and the first escalation at once", got)
	}
	for i := 0; i < 20; i++ {
		if got := s.reported(warning, critical); got != 0 {
			t.Fatalf("swing %d reported again; one subject on a threshold floods the alert budget", i)
		}
	}
	if got := s.engine.ActiveIssues(); len(got) != 1 || got[0].Severity != critical {
		t.Errorf("active %+v, want the current severity", got)
	}
}

func TestAnIssueThatReallyEasedIsReportedWhenItWorsensAgain(t *testing.T) {
	s := newSeverityStepper(t, time.Minute)
	s.reported(warning, warning, warning, critical)
	if got := s.reported(warning, warning, warning); got != 0 {
		t.Errorf("easing reported %d times, want 0", got)
	}
	if got := s.reported(critical); got != 1 {
		t.Errorf("worsening after a full hold time reported %d times, want 1", got)
	}
}

func TestAnUnseenSeverityIsReportedAtOnceDuringASwing(t *testing.T) {
	s := newSeverityStepper(t, time.Minute)
	s.reported(warning, warning, warning, critical, warning)
	if got := s.reported(fatal); got != 1 {
		t.Errorf("first fatal reported %d times, want 1", got)
	}
	if got := s.reported(critical, fatal, critical, fatal); got != 0 {
		t.Errorf("swing below fatal reported %d times, want 0", got)
	}
}

func TestAClearedIssueForgetsTheSeverityItWasReportedAt(t *testing.T) {
	s := newSeverityStepper(t, time.Minute)
	s.reported(warning, warning, warning, critical)
	rules := s.engine.rules
	s.engine.rules = nil
	s.reported(critical)
	if got := len(s.engine.told); got != 0 {
		t.Fatalf("%d reported severities kept after the issue cleared", got)
	}
	s.engine.rules = rules
	if got := s.reported(warning, warning, warning, critical); got != 2 {
		t.Errorf("a new activation reported %d times, want the activation and its escalation", got)
	}
}
