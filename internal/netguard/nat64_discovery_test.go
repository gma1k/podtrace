package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/netguard/blocklist"
)

func withNAT64Lookup(t *testing.T, lookup func(context.Context, string) ([]net.IP, error)) {
	t.Helper()
	origLookup, origDiscoverer, origPrefixes := lookupNAT64, nat64, blocklist.NAT64Prefixes()
	t.Cleanup(func() {
		lookupNAT64, nat64 = origLookup, origDiscoverer
		blocklist.SetNAT64Prefixes(origPrefixes)
	})
	lookupNAT64 = lookup
	nat64 = newNAT64Discoverer()
	blocklist.SetNAT64Prefixes(nil)
}

func answers(addrs ...string) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, host string) ([]net.IP, error) {
		if host != nat64DiscoveryName {
			return nil, errors.New("unexpected name " + host)
		}
		var out []net.IP
		for _, a := range addrs {
			out = append(out, net.ParseIP(a))
		}
		return out, nil
	}
}

func TestNAT64PrefixesAreFoundInEachRFC6052Format(t *testing.T) {
	got := nat64PrefixesFrom([]net.IP{
		net.ParseIP("2001:db8:122::c000:aa"),
		net.ParseIP("2001:db8:122::c000:ab"),
		net.ParseIP("2001:db8:64:c000:0:aa00::"),
		net.ParseIP("2001:db8:c000:ab::"),
		net.ParseIP("64:ff9b::192.0.0.170"),
		net.ParseIP("2001:db8:999::1"),
		net.ParseIP("192.0.0.170"),
		nil,
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:122::/96"),
		netip.MustParsePrefix("2001:db8:64::/48"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("64:ff9b::/96"),
	}
	if len(got) != len(want) {
		t.Fatalf("prefixes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("prefixes = %v, want %v", got, want)
		}
	}
}

func TestADiscoveredPrefixMakesTheGuardRefuseMetadataBehindIt(t *testing.T) {
	withNAT64Lookup(t, answers("2001:db8:64:c000:0:aa00::"))
	var reported []netip.Prefix
	nat64.onChange = func(p []netip.Prefix) { reported = p }
	nat64.refresh(context.Background())

	if len(reported) != 1 || reported[0] != netip.MustParsePrefix("2001:db8:64::/48") {
		t.Fatalf("reported %v, want the /48", reported)
	}
	if !IsBlockedIP(net.ParseIP("2001:db8:64:a9fe:a9:fe00::")) {
		t.Fatal("169.254.169.254 behind the discovered prefix was not refused")
	}
	if _, err := HardenedClient(time.Second).Get("http://[2001:db8:64:a9fe:a9:fe00::]/latest/meta-data/"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("GET = %v, want the dial refused", err)
	}

	reported = nil
	nat64.refresh(context.Background())
	if reported != nil {
		t.Fatalf("an unchanged answer was reported again: %v", reported)
	}
}

func TestADiscoveredPrefixAppliesTheOptInPrivateRangeCheck(t *testing.T) {
	t.Setenv("PODTRACE_EXPORTER_BLOCK_PRIVATE", "true")
	withNAT64Lookup(t, answers("2001:db8:122::c000:aa"))
	nat64.refresh(context.Background())
	if !IsBlockedIP(net.ParseIP("2001:db8:122::a00:5")) {
		t.Fatal("10.0.0.5 behind the discovered prefix passed blockPrivateRanges")
	}
	if !IsBlockedIP(net.ParseIP("64:ff9b:1::a00:5")) {
		t.Fatal("10.0.0.5 under the local-use range passed blockPrivateRanges")
	}
	if IsBlockedIP(net.ParseIP("2001:db8:122::808:808")) {
		t.Fatal("8.8.8.8 behind the discovered prefix was refused")
	}
}

func TestNoDNS64ClearsThePrefixesAndAFailedLookupKeepsThem(t *testing.T) {
	withNAT64Lookup(t, answers("2001:db8:122::c000:aa"))
	nat64.refresh(context.Background())
	if len(blocklist.NAT64Prefixes()) != 1 {
		t.Fatal("prefix not recorded")
	}

	lookupNAT64 = func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: nat64DiscoveryName, IsTimeout: true}
	}
	nat64.refresh(context.Background())
	if len(blocklist.NAT64Prefixes()) != 1 {
		t.Fatal("a failed lookup dropped the prefix found before")
	}

	var cleared atomic.Bool
	nat64.onChange = func(p []netip.Prefix) { cleared.Store(len(p) == 0) }
	lookupNAT64 = func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: nat64DiscoveryName, IsNotFound: true}
	}
	nat64.refresh(context.Background())
	if len(blocklist.NAT64Prefixes()) != 0 || !cleared.Load() {
		t.Fatalf("no AAAA record left %v, cleared reported %v", blocklist.NAT64Prefixes(), cleared.Load())
	}
}

func TestDiscoveryRefreshesUntilItsContextEnds(t *testing.T) {
	var lookups atomic.Int32
	withNAT64Lookup(t, func(context.Context, string) ([]net.IP, error) {
		lookups.Add(1)
		return nil, &net.DNSError{IsNotFound: true}
	})
	saved := nat64RefreshEvery
	nat64RefreshEvery = 5 * time.Millisecond
	t.Cleanup(func() { nat64RefreshEvery = saved })

	ctx, cancel := context.WithCancel(context.Background())
	StartNAT64Discovery(ctx, nil)
	StartNAT64Discovery(ctx, nil)
	nat64.await(context.Background())
	deadline := time.Now().Add(2 * time.Second)
	for lookups.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if lookups.Load() < 3 {
		t.Fatalf("lookups = %d, want the hourly refresh to run", lookups.Load())
	}
	time.Sleep(20 * time.Millisecond)
	settled := lookups.Load()
	time.Sleep(30 * time.Millisecond)
	if lookups.Load() != settled {
		t.Fatal("discovery kept running after its context ended")
	}
}

func TestADialWaitsForTheFirstDiscoveryOnlySoLong(t *testing.T) {
	release := make(chan struct{})
	withNAT64Lookup(t, func(ctx context.Context, _ string) ([]net.IP, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, ctx.Err()
	})
	t.Cleanup(func() { close(release) })
	saved := nat64DiscoveryWait
	nat64DiscoveryWait = 20 * time.Millisecond
	t.Cleanup(func() { nat64DiscoveryWait = saved })

	begin := time.Now()
	nat64.await(context.Background())
	if time.Since(begin) > 10*time.Millisecond {
		t.Fatal("waited for a discovery that was never started")
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nat64.start(ctx, nil)
	begin = time.Now()
	nat64.await(context.Background())
	if waited := time.Since(begin); waited < nat64DiscoveryWait || waited > time.Second {
		t.Fatalf("waited %s, want about %s", waited, nat64DiscoveryWait)
	}

	done, stop := context.WithCancel(context.Background())
	stop()
	begin = time.Now()
	nat64.await(done)
	if time.Since(begin) > 10*time.Millisecond {
		t.Fatal("a cancelled caller kept waiting")
	}
}

func TestTheDefaultDiscoveryLookupHonoursItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lookupNAT64(ctx, nat64DiscoveryName); err == nil {
		t.Fatal("a cancelled lookup succeeded")
	}
}
