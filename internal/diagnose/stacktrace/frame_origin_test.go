package stacktrace

import (
	"context"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func swapProcessIdentity(t *testing.T, cgroup, start func(uint32) (uint64, bool)) {
	t.Helper()
	origCgroup, origStart := processCgroupID, processStartNS
	processCgroupID, processStartNS = cgroup, start
	t.Cleanup(func() { processCgroupID, processStartNS = origCgroup, origStart })
}

func useIdentity(t *testing.T, cgroupID uint64, cgroupOK bool, startNS uint64, startOK bool) {
	t.Helper()
	swapProcessIdentity(t, func(uint32) (uint64, bool) { return cgroupID, cgroupOK },
		func(uint32) (uint64, bool) { return startNS, startOK })
}

func codeAddress(t *testing.T) uint64 {
	t.Helper()
	pc, _, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("no caller PC available")
	}
	return uint64(pc)
}

func TestTicksToNS(t *testing.T) {
	cases := []struct{ ticks, hz, want uint64 }{
		{250, 100, 2_500_000_000},
		{1, 1000, 1_000_000},
		{7, 0, 0},
		{30_000_000_017, 100, 300_000_000_170_000_000},
	}
	for _, c := range cases {
		if got := ticksToNS(c.ticks, c.hz); got != c.want {
			t.Errorf("ticksToNS(%d, %d) = %d, want %d", c.ticks, c.hz, got, c.want)
		}
	}
}

func TestSameProcessRefusesAPidNowInAnotherCgroup(t *testing.T) {
	useIdentity(t, 99, true, 0, false)
	r := &stackResolver{}
	if r.sameProcess(Origin{PID: 4242, CgroupID: 7}) {
		t.Fatal("a pid now in cgroup 99 accepted for an event from cgroup 7")
	}
	if !r.sameProcess(Origin{PID: 4243, CgroupID: 99}) {
		t.Fatal("a pid still in the event's cgroup refused")
	}
}

func TestSameProcessRefusesAProcessThatStartedAfterTheCapture(t *testing.T) {
	useIdentity(t, 7, true, 2_000, true)
	r := &stackResolver{}
	if r.sameProcess(Origin{PID: 4242, CgroupID: 7, AtNS: 1_000}) {
		t.Fatal("a process started after the capture accepted")
	}
	if !r.sameProcess(Origin{PID: 4242, CgroupID: 7, AtNS: 2_000}) {
		t.Fatal("a process started at the capture refused")
	}
	if !r.sameProcess(Origin{PID: 4242, CgroupID: 7, AtNS: 3_000}) {
		t.Fatal("a process started before the capture refused")
	}
}

func TestSameProcessKeepsWhatCannotBeChecked(t *testing.T) {
	useIdentity(t, 0, false, 0, false)
	r := &stackResolver{}
	if !r.sameProcess(Origin{PID: 4242, CgroupID: 7, AtNS: 1}) {
		t.Fatal("an unverifiable process refused")
	}
}

func TestAnOriginWithoutCgroupOrTimeIsNeverLookedUp(t *testing.T) {
	swapProcessIdentity(t, func(uint32) (uint64, bool) {
		t.Fatal("cgroup looked up for an origin with nothing to compare")
		return 0, false
	}, func(uint32) (uint64, bool) {
		t.Fatal("start time looked up for an origin with nothing to compare")
		return 0, false
	})
	r := &stackResolver{}
	if !r.sameProcess(Origin{PID: 4242}) {
		t.Fatal("a bare pid refused")
	}
}

func TestEachPidIsLookedUpOncePerReport(t *testing.T) {
	cgroupLookups, startLookups := 0, 0
	swapProcessIdentity(t, func(uint32) (uint64, bool) {
		cgroupLookups++
		return 7, true
	}, func(uint32) (uint64, bool) {
		startLookups++
		return 1, true
	})
	r := &stackResolver{}
	for i := 0; i < 5; i++ {
		r.sameProcess(Origin{PID: 4242, CgroupID: 7, AtNS: 10})
	}
	r.sameProcess(Origin{PID: 4243, CgroupID: 7, AtNS: 10})
	if cgroupLookups != 2 || startLookups != 2 {
		t.Fatalf("lookups = %d cgroup, %d start; want 2 each", cgroupLookups, startLookups)
	}
}

func TestAReusedPidsFrameStaysARawAddress(t *testing.T) {
	addr := codeAddress(t)
	pid := uint32(os.Getpid())

	useIdentity(t, 7, true, 0, false)
	named := NewResolver().ResolveFrame(context.Background(), Origin{PID: pid, CgroupID: 7}, addr)
	if named == "" || named == fmt.Sprintf("0x%x", addr) {
		t.Fatalf("a frame of the live process = %q, want it named", named)
	}

	useIdentity(t, 99, true, 0, false)
	raw := NewResolver().ResolveFrame(context.Background(), Origin{PID: pid, CgroupID: 7}, addr)
	if raw != fmt.Sprintf("0x%x", addr) {
		t.Fatalf("a frame of a reused pid = %q, want the raw address", raw)
	}
}

func TestAnOriginWithNothingToCheckIsNotLookedUp(t *testing.T) {
	swapProcessIdentity(t, func(uint32) (uint64, bool) {
		t.Fatal("the process was looked up")
		return 0, false
	}, func(uint32) (uint64, bool) {
		t.Fatal("the process was looked up")
		return 0, false
	})
	origin := Origin{PID: uint32(os.Getpid())}
	if got := NewResolver().ResolveFrame(context.Background(), origin, codeAddress(t)); strings.HasPrefix(got, "0x") {
		t.Fatalf("a frame with no cgroup or capture time = %q, want it named", got)
	}
}

func TestOriginOfCarriesTheEventsProcessIdentity(t *testing.T) {
	got := OriginOf(&events.Event{PID: 3, CgroupID: 4, Timestamp: 5})
	if got != (Origin{PID: 3, CgroupID: 4, AtNS: 5}) {
		t.Fatalf("OriginOf = %+v", got)
	}
}

type stackEvents []*events.Event

func (s stackEvents) GetEvents() []*events.Event { return s }

func TestTheHotStackSectionLeavesAReusedPidsFramesRaw(t *testing.T) {
	addr := codeAddress(t)
	useIdentity(t, 99, true, 0, false)
	ev := &events.Event{Type: events.EventLockContention, PID: uint32(os.Getpid()), CgroupID: 7, Stack: []uint64{addr, addr}}
	got := GenerateStackTraceSectionWithContext(stackEvents{ev}, context.Background())
	if !strings.Contains(got, fmt.Sprintf("#0 0x%x\n", addr)) || !strings.Contains(got, fmt.Sprintf("#1 0x%x\n", addr)) {
		t.Fatalf("section does not leave the reused pid's frames raw:\n%s", got)
	}
}

func TestALiveProcessHasAStartTimeAndAMissingOneDoesNot(t *testing.T) {
	start, ok := processStartNS(uint32(os.Getpid()))
	if !ok || start == 0 {
		t.Fatalf("processStartNS = %d, %v", start, ok)
	}
	if _, ok := processStartNS(math.MaxUint32); ok {
		t.Fatal("a pid that cannot exist has a start time")
	}
}
