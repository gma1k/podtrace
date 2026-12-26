package correlator

import (
	"fmt"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestErrorsOfOneInstantMakeTheSameChainsInAnyOrder(t *testing.T) {
	var evs []*events.Event
	for pool := range 8 {
		for code := range 3 {
			evs = append(evs, &events.Event{Type: events.EventConnect, Timestamp: 1000, Error: int32(-111 + code), Target: fmt.Sprintf("10.0.0.%d:80", pool)})
			evs = append(evs, &events.Event{Type: events.EventTCPSend, Timestamp: 1000, Error: int32(-111 + code), Target: fmt.Sprintf("10.0.0.%d:80", pool)})
		}
	}
	var want string
	for shift := range len(evs) {
		ec := NewErrorCorrelator(time.Minute)
		for i := range evs {
			ec.AddEvent(evs[(i+shift)%len(evs)], nil)
		}
		got := ""
		for _, chain := range ec.GetChains() {
			for _, e := range chain.Chain {
				got += fmt.Sprintln(e.Operation, e.Target, e.ErrorCode)
			}
		}
		if shift == 0 {
			want = got
		}
		if got != want {
			t.Fatalf("chains depend on arrival order:\n%s\nwant\n%s", got, want)
		}
	}
}

func TestChainsWithEqualRootsAreOrderedByWhatTheyShare(t *testing.T) {
	for range 20 {
		ec := NewErrorCorrelator(time.Minute)
		for _, pod := range []string{"b", "a", "c"} {
			for range 2 {
				ec.AddEvent(&events.Event{Type: events.EventConnect, Timestamp: 1000, Error: -111}, map[string]interface{}{"target_pod": pod})
			}
		}
		got := ""
		for _, chain := range ec.GetChains() {
			got += chain.RootCause.Context["target_pod"]
		}
		if got != "abc" {
			t.Fatalf("chains came back %q, want abc", got)
		}
	}
}
