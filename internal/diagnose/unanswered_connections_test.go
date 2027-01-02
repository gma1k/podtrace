package diagnose

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose/detector"
	"github.com/gma1k/podtrace/internal/diagnose/report"
	"github.com/gma1k/podtrace/internal/events"
)

func unansweredConnect() *events.Event {
	return &events.Event{Type: events.EventConnectResult, TCPState: events.ConnectResultUnanswered, Target: "10.96.0.5:9999"}
}

func TestConnectionsWithoutAnAnswerAreReportedButNotAsFailures(t *testing.T) {
	d := NewDiagnostician()
	for i := 0; i < 10; i++ {
		d.AddEvent(&events.Event{Type: events.EventConnect, Target: "10.96.0.5:9999"})
		d.AddEvent(unansweredConnect())
	}
	d.AddEvent(&events.Event{Type: events.EventConnect, Target: "10.96.0.6:80"})
	d.AddEvent(&events.Event{Type: events.EventConnectResult, Target: "10.96.0.6:80"})
	d.AddEvent(&events.Event{Type: events.EventConnect, Error: -113, Target: "10.96.0.7:80"})
	d.Finish()

	section := report.GenerateConnectionSection(d, d.endTime.Sub(d.startTime))
	if !strings.Contains(section, "Unanswered connections: 10 ") {
		t.Errorf("ten dropped connects are not reported:\n%s", section)
	}
	if !strings.Contains(section, "Failed connections: 1 of 2 attempts") {
		t.Errorf("unanswered connects changed the failure count:\n%s", section)
	}
	if got := d.ExportJSON().Connections["unanswered"]; got != 10 {
		t.Errorf("exported unanswered = %v, want 10", got)
	}
}

func TestAnsweredConnectsAreNotReportedAsUnanswered(t *testing.T) {
	d := NewDiagnostician()
	d.AddEvent(&events.Event{Type: events.EventConnect, Target: "10.96.0.6:80"})
	d.AddEvent(&events.Event{Type: events.EventConnectResult, Target: "10.96.0.6:80"})
	d.Finish()
	if section := report.GenerateConnectionSection(d, d.endTime.Sub(d.startTime)); strings.Contains(section, "Unanswered") {
		t.Errorf("every attempt was answered:\n%s", section)
	}
}

func TestUnansweredConnectsNeitherRaiseNorHideAConnectionFailureIssue(t *testing.T) {
	failureIssues := func(batch []*events.Event) int {
		count := 0
		for _, issue := range detector.DetectIssues(batch, 10, 100) {
			if issue.ID == detector.IDConnectionFailureRate {
				count++
			}
		}
		return count
	}
	var batch []*events.Event
	for i := 0; i < 90; i++ {
		batch = append(batch, unansweredConnect())
	}
	if got := failureIssues(batch); got != 0 {
		t.Errorf("unanswered connects alone raised %d failure issues", got)
	}
	batch = append(batch, &events.Event{Type: events.EventConnectResult}, &events.Event{Type: events.EventConnectResult, Error: -111})
	if got := failureIssues(batch); got != 1 {
		t.Errorf("half of the answered attempts failed: %d issues, want 1", got)
	}
}
