package detector

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestResourcePeaksKeepTheHighestNonNegativeUtilizationPerType(t *testing.T) {
	evs := []*events.Event{
		nil,
		{Type: events.EventTCPSend, Error: 99},
		{Type: events.EventResourceLimit, TCPState: 0, Error: 70},
		{Type: events.EventResourceLimit, TCPState: 0, Error: 91},
		{Type: events.EventResourceLimit, TCPState: 1, Error: -5},
		{Type: events.EventResourceLimit, TCPState: 2, Error: 85},
	}
	got := ResourcePeaks(evs)
	if len(got) != 2 || got[0] != 91 || got[2] != 85 {
		t.Fatalf("peaks = %v", got)
	}
	if ResourcePeaks(nil) != nil {
		t.Fatal("peaks of nothing are not nil")
	}
}

func TestAPeakTheSampleLostStillRaisesSaturation(t *testing.T) {
	issues := DetectIssuesWithResourcePeaks(nil, map[uint32]int{1: 97}, 10, 100)
	if len(issues) != 1 || issues[0].ID != IDResourceSaturation || issues[0].Subject.Resource != "Memory" {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestSaturationIssuesComeOutInResourceOrderEveryRun(t *testing.T) {
	peaks := map[uint32]int{2: 85, 0: 92, 1: 97, 7: 81, 5: 96}
	want := []string{"CPU", "Memory", "I/O", "Resource"}
	for run := 0; run < 50; run++ {
		issues := DetectIssuesWithResourcePeaks(nil, peaks, 10, 100)
		if len(issues) != len(want) {
			t.Fatalf("issues = %+v", issues)
		}
		for i, issue := range issues {
			if issue.Subject.Resource != want[i] {
				t.Fatalf("run %d: issue %d is %s, want %s", run, i, issue.Subject.Resource, want[i])
			}
		}
		if got := issues[3].Evidence[0].Value; got != 96 {
			t.Fatalf("merged unknown types peak = %v, want 96", got)
		}
	}
}

func TestDetectIssuesTakesPeaksFromItsEvents(t *testing.T) {
	issues := DetectIssues([]*events.Event{{Type: events.EventResourceLimit, TCPState: 2, Error: 99}}, 10, 100)
	if len(issues) != 1 || issues[0].Subject.Resource != "I/O" {
		t.Fatalf("issues = %+v", issues)
	}
}
