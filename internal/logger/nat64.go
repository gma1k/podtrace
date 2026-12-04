package logger

import (
	"net/netip"

	"go.uber.org/zap"
)

// NAT64PrefixesChanged reports the NAT64 prefixes the egress guard now
// decodes, each time discovery finds a different set.
func NAT64PrefixesChanged(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		Info("the NAT64 prefixes discovered before are gone; the egress guard decodes the well-known and local-use NAT64 ranges")
		return
	}
	Info("NAT64 prefixes discovered; the egress guard judges an IPv4 address embedded under them as the address it reaches",
		zap.Stringers("prefixes", prefixes))
}
