package netguard

import (
	"context"
	"net"
	"testing"

	"github.com/gma1k/podtrace/internal/netguard/blocklist"
)

func TestNAT64DiscoveryAsksForTheRootedNameSoNoSearchDomainCanAnswer(t *testing.T) {
	var asked []string
	withNAT64Lookup(t, func(_ context.Context, host string) ([]net.IP, error) {
		asked = append(asked, host)
		return []net.IP{net.ParseIP("2001:db8:64::c000:aa")}, nil
	})
	nat64.refresh(context.Background())
	if len(asked) != 1 || asked[0] != "ipv4only.arpa." {
		t.Fatalf("discovery asked for %q, want only the rooted name \"ipv4only.arpa.\"", asked)
	}
	if got := blocklist.NAT64Prefixes(); len(got) != 1 || got[0].String() != "2001:db8:64::/96" {
		t.Fatalf("prefixes = %v, want [2001:db8:64::/96]", got)
	}
}
