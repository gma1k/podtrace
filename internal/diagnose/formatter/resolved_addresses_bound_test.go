package formatter

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
)

func TestResolvedAddressesSaysHowManyMoreThereWere(t *testing.T) {
	got := ResolvedAddresses([]analyzer.TargetAddrs{{Target: "churn.example", Addrs: []string{"10.0.0.1", "10.0.0.2"}, Distinct: 1000}}, 5)
	if !strings.Contains(got, "churn.example -> 10.0.0.1, 10.0.0.2 (+998 more)\n") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestResolvedAddressesRendersAtMostTheBoundEvenIfGivenMore(t *testing.T) {
	addrs := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		addrs = append(addrs, "192.0.2.1")
	}
	got := ResolvedAddresses([]analyzer.TargetAddrs{{Target: "x", Addrs: addrs}}, 5)
	if n := strings.Count(got, "192.0.2.1"); n != analyzer.MaxResolvedAddrsPerName {
		t.Fatalf("rendered %d addresses, want %d", n, analyzer.MaxResolvedAddrsPerName)
	}
	if !strings.Contains(got, "(+42 more)") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestResolvedAddressesWithNothingHiddenSaysNothingMore(t *testing.T) {
	got := ResolvedAddresses([]analyzer.TargetAddrs{{Target: "x", Addrs: []string{"192.0.2.1"}, Distinct: 1}}, 5)
	if strings.Contains(got, "more") {
		t.Fatalf("got:\n%s", got)
	}
}
