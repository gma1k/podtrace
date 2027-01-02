package analyzer

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestUnansweredConnectionsAreCountedApartFromAttempts(t *testing.T) {
	results := []*events.Event{
		{Type: events.EventConnectResult, TCPState: events.ConnectResultUnanswered},
		{Type: events.EventConnectResult, TCPState: events.ConnectResultUnanswered},
		{Type: events.EventConnectResult},
		{Type: events.EventConnectResult, Error: -111},
		nil,
	}
	if got := UnansweredConnections(results); got != 2 {
		t.Errorf("unanswered = %d, want 2", got)
	}
	attempts, failed, unreachable, _ := ConnectionOutcomes(nil, results)
	if attempts != 2 || failed != 1 || unreachable != 0 {
		t.Errorf("attempts=%d failed=%d unreachable=%d, want 2, 1 and 0", attempts, failed, unreachable)
	}
}
