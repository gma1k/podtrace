package events

import "testing"

func TestOnlyAMarkedResultWithoutAnErrorIsUnanswered(t *testing.T) {
	for name, tc := range map[string]struct {
		event *Event
		want  bool
	}{
		"marked":             {&Event{Type: EventConnectResult, TCPState: ConnectResultUnanswered}, true},
		"established":        {&Event{Type: EventConnectResult}, false},
		"refused":            {&Event{Type: EventConnectResult, Error: -111, TCPState: ConnectResultUnanswered}, false},
		"connect call":       {&Event{Type: EventConnect, TCPState: ConnectResultUnanswered}, false},
		"established socket": {&Event{Type: EventTCPState, TCPState: 1}, false},
		"nil":                {nil, false},
	} {
		if got := IsUnansweredConnect(tc.event); got != tc.want {
			t.Errorf("%s: unanswered = %v, want %v", name, got, tc.want)
		}
	}
}
