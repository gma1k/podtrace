package tracer

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/events"
)

type fakePressureFlags struct {
	flags map[uint32]uint32
	err   error
}

func (f *fakePressureFlags) Put(key, value any) error {
	if f.err != nil {
		return f.err
	}
	f.flags[key.(uint32)] = value.(uint32)
	return nil
}

func TestAHostnameCacheIsUnderPressureFromThreeQuartersFull(t *testing.T) {
	for _, tc := range []struct {
		o    dnsNameOccupancy
		want bool
	}{
		{dnsNameOccupancy{entries: 24575, capacity: 32768, known: true}, false},
		{dnsNameOccupancy{entries: 24576, capacity: 32768, known: true}, true},
		{dnsNameOccupancy{entries: 32768, capacity: 32768, known: true}, true},
		{dnsNameOccupancy{entries: 32768, capacity: 32768}, false},
		{dnsNameOccupancy{entries: 5, known: true}, false},
	} {
		if got := tc.o.underPressure(); got != tc.want {
			t.Errorf("%+v under pressure = %v, want %v", tc.o, got, tc.want)
		}
	}
}

func TestPressureFlagsReachBothWritersAndFollowTheCount(t *testing.T) {
	m := newNameCacheMaps()
	tr := &Tracer{dnsNames: m.cache}
	flags := &fakePressureFlags{flags: map[uint32]uint32{}}

	tr.applyDNSNamePressure(flags, [2]dnsNameOccupancy{
		{entries: 30000, capacity: 32768, known: true},
		{entries: 10, capacity: 32768, known: true},
	})
	if flags.flags[0] != 1 || flags.flags[1] != 0 {
		t.Errorf("kernel flags = %v, want IPv4 under pressure only", flags.flags)
	}
	if !m.cache.underPressure(dnsNameFamilyV4) || m.cache.underPressure(dnsNameFamilyV6) {
		t.Error("the decoder must see the same pressure as the kernel")
	}

	tr.applyDNSNamePressure(flags, [2]dnsNameOccupancy{
		{entries: 30000, capacity: 32768, known: true},
		{known: false},
	})
	tr.applyDNSNamePressure(flags, [2]dnsNameOccupancy{
		{entries: 100, capacity: 32768, known: true},
		{entries: 30000, capacity: 32768, known: true},
	})
	if flags.flags[0] != 0 || flags.flags[1] != 1 {
		t.Errorf("kernel flags = %v, want pressure moved to IPv6", flags.flags)
	}
	if m.cache.underPressure(dnsNameFamilyV4) || !m.cache.underPressure(dnsNameFamilyV6) {
		t.Error("the decoder kept a stale pressure flag")
	}
}

func TestAFailedFlagWriteLeavesTheDecoderAsItWas(t *testing.T) {
	m := newNameCacheMaps()
	tr := &Tracer{dnsNames: m.cache}
	tr.applyDNSNamePressure(&fakePressureFlags{err: errors.New("gone")}, [2]dnsNameOccupancy{
		{entries: 32768, capacity: 32768, known: true},
	})
	if m.cache.underPressure(dnsNameFamilyV4) {
		t.Error("the decoder shrank its window while the kernel kept its own")
	}
	if tr.dnsNamePressure[0].Load() {
		t.Error("a failed write was remembered as pressure")
	}
}

func TestPressureWorksWithoutTheDecoder(t *testing.T) {
	tr := &Tracer{}
	flags := &fakePressureFlags{flags: map[uint32]uint32{}}
	tr.applyDNSNamePressure(flags, [2]dnsNameOccupancy{{entries: 32768, capacity: 32768, known: true}})
	if flags.flags[0] != 1 {
		t.Error("the kernel must be told about pressure even with the payload decoder off")
	}
}

func TestPressureIsRefreshedOnlyEveryFewSweeps(t *testing.T) {
	(&Tracer{}).refreshDNSNamePressure()
	tr := &Tracer{collection: &ebpf.Collection{Maps: map[string]*ebpf.Map{}}}
	for i := 0; i < 2*dnsNamePressureEvery; i++ {
		tr.refreshDNSNamePressure()
	}
	if got := tr.dnsNamePressureSweeps.Load(); got != 2*dnsNamePressureEvery {
		t.Errorf("sweeps = %d, want %d", got, 2*dnsNamePressureEvery)
	}
}

func TestUnderPressureAPodKeepsOnlyItsNewestNames(t *testing.T) {
	m := newNameCacheMaps()
	const victim, noisy = uint64(100), uint64(200)
	m.cache.rememberV4(victim, ipv4Of(1), "victim.example")
	m.cache.setPressure(0, true)
	m.cache.setPressure(1, true)

	const total = 3 * dnsResolvedCgroupFloor
	for i := 0; i < total; i++ {
		m.cache.rememberV4(noisy, ipv4Of(i), fmt.Sprintf("n%d.example", i))
		m.cache.rememberV6(noisy, ipv6Of(i), fmt.Sprintf("n%d.example", i))
	}

	if got := m.v4.rowsOf(noisy); got != dnsResolvedCgroupFloor {
		t.Errorf("the noisy pod holds %d IPv4 names under pressure, want its newest %d", got, dnsResolvedCgroupFloor)
	}
	if got := m.v6.rowsOf(noisy); got != dnsResolvedCgroupFloor {
		t.Errorf("the noisy pod holds %d IPv6 names under pressure, want its newest %d", got, dnsResolvedCgroupFloor)
	}
	if _, ok := m.nameV4(t, noisy, ipv4Of(total-dnsResolvedCgroupFloor-1)); ok {
		t.Error("a name older than the floor survived under pressure")
	}
	if _, ok := m.nameV4(t, noisy, ipv4Of(total-dnsResolvedCgroupFloor)); !ok {
		t.Error("the oldest name within the floor was dropped")
	}
	if name, ok := m.nameV4(t, victim, ipv4Of(1)); !ok || name != "victim.example" {
		t.Errorf("the quiet pod's name is %q (%v); pods below the floor keep all of theirs", name, ok)
	}
}

func TestTheFloorSlotStaysInTheDecodersRing(t *testing.T) {
	for _, tc := range []struct{ slot, want uint32 }{
		{dnsResolvedCgroupBudget, 2*dnsResolvedCgroupBudget - dnsResolvedCgroupFloor},
		{dnsResolvedCgroupBudget + dnsResolvedCgroupFloor, dnsResolvedCgroupBudget},
		{2*dnsResolvedCgroupBudget - 1, 2*dnsResolvedCgroupBudget - 1 - dnsResolvedCgroupFloor},
	} {
		if got := dnsNameFloorSlot(tc.slot); got != tc.want {
			t.Errorf("dnsNameFloorSlot(%d) = %d, want %d", tc.slot, got, tc.want)
		}
	}
}

func TestSettingPressureOnNoDecoderIsHarmless(t *testing.T) {
	var c *dnsNameCache
	c.setPressure(0, true)
}

func TestTheSweeperRefreshesTheHostnameCachePressure(t *testing.T) {
	tr := &Tracer{collection: &ebpf.Collection{Maps: map[string]*ebpf.Map{}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		tr.runDNSTimeoutSweeper(ctx, make(chan *events.Event, 1))
		close(done)
	}()
	deadline := time.Now().Add(3 * dnsTimeoutSweepEvery)
	for tr.dnsNamePressureSweeps.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if tr.dnsNamePressureSweeps.Load() == 0 {
		t.Error("a sweep did not refresh the hostname cache pressure")
	}
}
