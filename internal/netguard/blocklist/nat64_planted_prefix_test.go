package blocklist

import (
	"net"
	"net/netip"
	"testing"
)

func TestANAT64PrefixNeverUnblocksAnAddressBlockedAsIs(t *testing.T) {
	saved := NAT64Prefixes()
	t.Cleanup(func() { SetNAT64Prefixes(saved) })
	for _, host := range []string{"fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fe80::1", "fe80::a9fe:a9fe", "ff02::1"} {
		ip := net.ParseIP(host)
		for _, bits := range []int{32, 40, 48, 56, 64, 96} {
			prefix := netip.PrefixFrom(netip.MustParseAddr(host), bits).Masked()
			SetNAT64Prefixes([]netip.Prefix{prefix})
			if !IsBlocked(ip) {
				t.Fatalf("%s is allowed once %s is a NAT64 prefix (embedded %v)", host, prefix, EmbeddedIPv4s(ip))
			}
		}
	}
}

func TestADiscoveredULAPrefixStillGuardsTheIPv4AddressItReaches(t *testing.T) {
	saved := NAT64Prefixes()
	t.Cleanup(func() { SetNAT64Prefixes(saved) })
	SetNAT64Prefixes([]netip.Prefix{netip.MustParsePrefix("fd64:1::/96")})
	if !IsBlocked(net.ParseIP("fd64:1::a9fe:a9fe")) {
		t.Fatal("169.254.169.254 behind a ULA NAT64 prefix is allowed")
	}
	if IsBlocked(net.ParseIP("fd64:1::a00:1")) {
		t.Fatal("10.0.0.1 behind a ULA NAT64 prefix is blocked")
	}
}
