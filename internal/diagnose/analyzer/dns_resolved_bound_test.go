package analyzer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestANameKeepsAtMostTheBoundOfAddressesAndCountsTheRest(t *testing.T) {
	var answers []string
	for i := 0; i < 100; i++ {
		answers = append(answers, fmt.Sprintf("10.0.%d.%d", i/250, i%250))
	}
	got := ResolvedAddresses([]*events.Event{dnsResp("churn.example", strings.Join(answers, ", ")), dnsResp("churn.example", answers[0])})
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	if len(got[0].Addrs) != MaxResolvedAddrsPerName || got[0].Distinct != 100 {
		t.Fatalf("kept %d of %d distinct", len(got[0].Addrs), got[0].Distinct)
	}
	if got[0].Addrs[0] != "10.0.0.0" || got[0].Addrs[MaxResolvedAddrsPerName-1] != "10.0.0.7" {
		t.Fatalf("kept %v, want the first addresses seen", got[0].Addrs)
	}
}

func TestNamesWithEqualFanOutAreOrderedByName(t *testing.T) {
	for run := 0; run < 20; run++ {
		got := ResolvedAddresses([]*events.Event{
			dnsResp("b.example", "10.0.0.1"),
			dnsResp("c.example", "10.0.0.1, 10.0.0.2"),
			dnsResp("a.example", "10.0.0.3"),
		})
		if len(got) != 3 || got[0].Target != "c.example" || got[1].Target != "a.example" || got[2].Target != "b.example" {
			t.Fatalf("order = %+v", got)
		}
	}
}
