package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/netguard/blocklist"
)

// A NAT64 gateway reaches an IPv4 address embedded in an IPv6 one, so the
// guard must judge such an address as the IPv4 address it reaches. The
// well-known prefix (64:ff9b::/96) and the local-use range are known up
// front; a network-specific prefix is the network's own address space, and
// is found the way RFC 7050 describes: the AAAA records DNS64 synthesises
// for ipv4only.arpa embed that name's two well-known IPv4 addresses under
// the prefix in use.
//
// The name is rooted (trailing dot) so the resolver asks for it as written.
// A relative name with fewer dots than the resolver's ndots (5 in a pod
// using cluster DNS) is first tried under each search domain, and
// ipv4only.arpa.svc.cluster.local is Service "ipv4only" in namespace
// "arpa": whoever controls that namespace could answer with AAAA records of
// their choosing and plant a prefix that turns guarded addresses into ones
// judged only by an embedded IPv4 address.
const (
	nat64DiscoveryName = "ipv4only.arpa."

	nat64LookupTimeout = 5 * time.Second

	nat64RefreshInterval = time.Hour
)

var nat64WellKnownIPv4s = []netip.Addr{
	netip.MustParseAddr("192.0.0.170"),
	netip.MustParseAddr("192.0.0.171"),
}

// nat64PrefixLengths are the prefix lengths RFC 6052 defines, longest first:
// an address is matched against the longest format first.
var nat64PrefixLengths = []int{96, 64, 56, 48, 40, 32}

var (
	lookupNAT64 = func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip6", host)
	}
	nat64RefreshEvery = nat64RefreshInterval

	nat64DiscoveryWait = 2 * time.Second
)

type nat64Discoverer struct {
	once    sync.Once
	started chan struct{}
	done    chan struct{}

	onChange func([]netip.Prefix)
}

var nat64 = newNAT64Discoverer()

func newNAT64Discoverer() *nat64Discoverer {
	return &nat64Discoverer{started: make(chan struct{}), done: make(chan struct{})}
}

// StartNAT64Discovery looks up this network's NAT64 prefixes in the
// background and refreshes them every hour until ctx ends. onChange, when
// set, is told each time the set of prefixes changes. Only the first call
// starts anything.
func StartNAT64Discovery(ctx context.Context, onChange func([]netip.Prefix)) {
	nat64.start(ctx, onChange)
}

func (d *nat64Discoverer) start(ctx context.Context, onChange func([]netip.Prefix)) {
	d.once.Do(func() {
		d.onChange = onChange
		close(d.started)
		go d.run(ctx)
	})
}

func (d *nat64Discoverer) run(ctx context.Context) {
	d.refresh(ctx)
	close(d.done)
	ticker := time.NewTicker(nat64RefreshEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.refresh(ctx)
		}
	}
}

// await waits for the first discovery, at most nat64DiscoveryWait, so a
// connection made right at startup is judged with the network's prefixes.
func (d *nat64Discoverer) await(ctx context.Context) {
	select {
	case <-d.started:
	default:
		return
	}
	timer := time.NewTimer(nat64DiscoveryWait)
	defer timer.Stop()
	select {
	case <-d.done:
	case <-ctx.Done():
	case <-timer.C:
	}
}

// refresh records the prefixes the lookup finds. A name with no AAAA record
// means no DNS64 and clears them; a failed lookup keeps what was found
// before.
func (d *nat64Discoverer) refresh(ctx context.Context) {
	lookupCtx, cancel := context.WithTimeout(ctx, nat64LookupTimeout)
	defer cancel()
	ips, err := lookupNAT64(lookupCtx, nat64DiscoveryName)
	if err != nil && !noSuchName(err) {
		return
	}
	prefixes := nat64PrefixesFrom(ips)
	before := blocklist.NAT64Prefixes()
	blocklist.SetNAT64Prefixes(prefixes)
	if d.onChange != nil && !slices.Equal(before, prefixes) {
		d.onChange(prefixes)
	}
}

// noSuchName reports whether the lookup answered that the name has no
// address of the asked type, as opposed to failing.
func noSuchName(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// nat64PrefixesFrom finds, in each synthesised address, the RFC 6052 format
// that carries one of ipv4only.arpa's well-known IPv4 addresses, and returns
// the prefix in front of it.
func nat64PrefixesFrom(ips []net.IP) []netip.Prefix {
	var out []netip.Prefix
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || !addr.Is6() || addr.Is4In6() {
			continue
		}
		a := addr.As16()
		for _, bits := range nat64PrefixLengths {
			v4 := blocklist.EmbeddedIPv4At(a, bits)
			if !slices.Contains(nat64WellKnownIPv4s, v4) {
				continue
			}
			p := netip.PrefixFrom(addr, bits).Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
			break
		}
	}
	return out
}
