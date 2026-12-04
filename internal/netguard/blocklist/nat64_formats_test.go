package blocklist

import (
	"net"
	"net/netip"
	"testing"
)

func withNAT64Prefixes(t *testing.T, prefixes ...string) {
	t.Helper()
	saved := NAT64Prefixes()
	t.Cleanup(func() { SetNAT64Prefixes(saved) })
	var ps []netip.Prefix
	for _, p := range prefixes {
		ps = append(ps, netip.MustParsePrefix(p))
	}
	SetNAT64Prefixes(ps)
}

func TestLocalUseNAT64AddressesAreJudgedAsTheIPv4TheyReach(t *testing.T) {
	withNAT64Prefixes(t)
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"64:ff9b:1::a9fe:a9fe", true},
		{"64:ff9b:1:abcd::a9fe:a9fe", true},
		{"64:ff9b:1:a9fe:a9:fe00::", true},
		{"64:ff9b:1:a9:fe:a900:fe00:0", true},
		{"64:ff9b:1::64:6464:c800:0", true},
		{"64:ff9b:1::808:808", false},
		{"64:ff9b:1::a00:1", false},
		{"64:ff9b:2::a9fe:a9fe", false},
	} {
		if got := IsBlocked(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsBlocked(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestADiscoveredNAT64PrefixIsDecodedWithItsOwnLength(t *testing.T) {
	withNAT64Prefixes(t, "2001:db8:64::/48", "2001:db8:122::/96")
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"2001:db8:64:a9fe:a9:fe00::", true},
		{"2001:db8:64:808:8:800::", false},
		{"2001:db8:122::a9fe:a9fe", true},
		{"2001:db8:122::808:808", false},
		{"2001:db8:999::a9fe:a9fe", false},
	} {
		if got := IsBlocked(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsBlocked(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestADiscoveredLocalUsePrefixReplacesTheGuessedFormats(t *testing.T) {
	withNAT64Prefixes(t, "64:ff9b:1:a::/96")
	got := EmbeddedIPv4s(net.ParseIP("64:ff9b:1:a::808:808"))
	if len(got) != 1 || !got[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("EmbeddedIPv4s = %v, want only 8.8.8.8 from the discovered /96", got)
	}
}

func TestSetNAT64PrefixesKeepsOnlyRFC6052Lengths(t *testing.T) {
	withNAT64Prefixes(t, "2001:db8::/33", "2001:db8:1::/64", "10.0.0.0/8", "::ffff:0:0/96", "2001:db8:2:3::5/56")
	got := NAT64Prefixes()
	want := []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/56")}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("NAT64Prefixes = %v, want %v", got, want)
	}
}

func TestNoPrefixesRecordedYetIsEmpty(t *testing.T) {
	saved := nat64Prefixes.Swap(nil)
	t.Cleanup(func() { nat64Prefixes.Store(saved) })
	if got := NAT64Prefixes(); got != nil {
		t.Fatalf("NAT64Prefixes = %v, want nil", got)
	}
}

func TestEmbeddedIPv4AtFollowsEachRFC6052Format(t *testing.T) {
	for _, tc := range []struct {
		addr string
		bits int
	}{
		{"2001:db8:c000:221::", 32},
		{"2001:db8:1c0:2:21::", 40},
		{"2001:db8:122:c000:2:2100::", 48},
		{"2001:db8:122:3c0:0:221::", 56},
		{"2001:db8:122:344:c0:2:2100:0", 64},
		{"2001:db8:122:344::192.0.2.33", 96},
	} {
		if got := EmbeddedIPv4At(netip.MustParseAddr(tc.addr).As16(), tc.bits); got != netip.MustParseAddr("192.0.2.33") {
			t.Errorf("EmbeddedIPv4At(%s, %d) = %s, want 192.0.2.33", tc.addr, tc.bits, got)
		}
	}
}
