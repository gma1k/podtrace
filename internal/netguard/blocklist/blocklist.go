// Package blocklist is the one definition of the addresses an exporter must
// never reach. It has no dependencies so the API admission checks and the
// runtime egress guard (internal/netguard) judge an endpoint identically.
package blocklist

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
)

var metadataHosts = []net.IP{
	net.ParseIP("fd00:ec2::254"),      // AWS IMDS over IPv6
	net.ParseIP("fd20:ce::254"),       // GCP metadata server over IPv6
	net.ParseIP("fd00:c1::a9fe:a9fe"), // Oracle Cloud IMDS over IPv6
	net.ParseIP("100.100.100.200"),    // Alibaba Cloud metadata
	net.ParseIP("168.63.129.16"),      // Azure WireServer / host agent
}

var nat64Prefix = [12]byte{0x00, 0x64, 0xff, 0x9b}

// localUseNAT64 is the range RFC 8215 sets aside for NAT64 prefixes a network
// chooses for itself.
var localUseNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")

// nat64PrefixLengths are the prefix lengths RFC 6052 defines.
var nat64PrefixLengths = []int{32, 40, 48, 56, 64, 96}

// nat64Prefixes are the network's own NAT64 prefixes, as discovered at run
// time (RFC 7050). Each is decoded with its exact length.
var nat64Prefixes atomic.Pointer[[]netip.Prefix]

// SetNAT64Prefixes records the NAT64 prefixes this network translates
// through, so an IPv4 address embedded under one of them is judged as the
// IPv4 address the translator reaches. A prefix whose length RFC 6052 does
// not define is ignored.
func SetNAT64Prefixes(prefixes []netip.Prefix) {
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.Addr().Is6() && !p.Addr().Is4In6() && slices.Contains(nat64PrefixLengths, p.Bits()) {
			kept = append(kept, p.Masked())
		}
	}
	nat64Prefixes.Store(&kept)
}

// NAT64Prefixes returns the prefixes SetNAT64Prefixes recorded.
func NAT64Prefixes() []netip.Prefix {
	if p := nat64Prefixes.Load(); p != nil {
		return slices.Clone(*p)
	}
	return nil
}

// IsBlocked reports whether ip is cloud-metadata / link-local
// (169.254.0.0/16, fe80::/10), a known metadata host outside that range, the
// unspecified address, or multicast. An IPv4 address embedded in a NAT64 or
// IPv4-compatible IPv6 address is also judged as the IPv4 address it
// reaches; IPv4-mapped forms are covered by net.IP itself. A nil ip is
// blocked.
//
// The address itself is always judged first: a NAT64 prefix only adds the
// embedded IPv4 address's verdict, so a prefix that happens to cover a
// metadata host or link-local range (discovered or planted) can never make
// that address reachable.
func IsBlocked(ip net.IP) bool {
	if ip == nil || blockedAsIs(ip) {
		return true
	}
	return slices.ContainsFunc(EmbeddedIPv4s(ip), IsBlocked)
}

// blockedAsIs judges ip as the address it is, without translation.
func blockedAsIs(ip net.IP) bool {
	if ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	return slices.ContainsFunc(metadataHosts, ip.Equal)
}

// EmbeddedIPv4s returns the IPv4 addresses an IPv6 address may reach through
// translation, or nil when it embeds none:
//   - well-known NAT64 (64:ff9b::/96) and IPv4-compatible (::/96, excluding
//     :: and ::1) addresses carry it in the low 32 bits;
//   - under a NAT64 prefix discovered for this network it sits where that
//     prefix's RFC 6052 format puts it;
//   - under the local-use range 64:ff9b:1::/48 with no discovered prefix the
//     format is unknown, so every format a /48 or longer prefix allows is
//     tried and each IPv4 address found is returned. A format that would put
//     the IPv4 address in the zero bits of a longer prefix gives 0.0.0.0 and
//     is skipped.
func EmbeddedIPv4s(ip net.IP) []net.IP {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil
	}
	a := [16]byte(ip16)
	switch [12]byte(a[:12]) {
	case nat64Prefix:
		return []net.IP{rfc6052IPv4(a, 96)}
	case [12]byte{}:
		if a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] <= 1 {
			return nil
		}
		return []net.IP{rfc6052IPv4(a, 96)}
	}
	addr := netip.AddrFrom16(a)
	var out []net.IP
	for _, p := range NAT64Prefixes() {
		if p.Contains(addr) {
			out = append(out, rfc6052IPv4(a, p.Bits()))
		}
	}
	if len(out) > 0 || !localUseNAT64.Contains(addr) {
		return out
	}
	for _, bits := range nat64PrefixLengths {
		if bits < localUseNAT64.Bits() {
			continue
		}
		v4 := rfc6052IPv4(a, bits)
		if bits < 96 && v4.Equal(net.IPv4zero) {
			continue
		}
		out = append(out, v4)
	}
	return out
}

// EmbeddedIPv4At reads the IPv4 address an RFC 6052 address with a prefix of
// the given length carries: the 32 bits after the prefix, skipping bits 64-71
// (the "u" octet). prefixBits must be one of the RFC 6052 lengths.
func EmbeddedIPv4At(a [16]byte, prefixBits int) netip.Addr {
	var v4 [4]byte
	n := 0
	for i := prefixBits / 8; n < 4; i++ {
		if i == 8 {
			continue
		}
		v4[n] = a[i]
		n++
	}
	return netip.AddrFrom4(v4)
}

func rfc6052IPv4(a [16]byte, prefixBits int) net.IP {
	return net.IP(EmbeddedIPv4At(a, prefixBits).AsSlice()).To16()
}

// IsBlockedHost judges an endpoint host as the dial guard will: a literal
// IP by IsBlocked, a zone-scoped literal (fe80::1%eth0) as blocked because
// the dialer refuses it, and a DNS name as allowed here (the dial guard
// checks the address it resolves to).
func IsBlockedHost(host string) bool {
	if strings.Contains(host, "%") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return IsBlocked(ip)
}
