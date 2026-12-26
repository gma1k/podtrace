package processorigin

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/clock"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/cache"
	"github.com/gma1k/podtrace/internal/events"
)

func TestTicksToNS(t *testing.T) {
	for _, c := range []struct{ ticks, hz, want uint64 }{
		{250, 100, 2_500_000_000},
		{1, 1000, 1_000_000},
		{7, 0, 0},
		{30_000_000_017, 100, 300_000_000_170_000_000},
	} {
		if got := ticksToNS(c.ticks, c.hz); got != c.want {
			t.Errorf("ticksToNS(%d, %d) = %d, want %d", c.ticks, c.hz, got, c.want)
		}
	}
}

func checker(cgroupID uint64, cgroupOK bool, startNS uint64, startOK bool, lookups *int) *Checker {
	return &Checker{
		CgroupID: func(uint32) (uint64, bool) { *lookups++; return cgroupID, cgroupOK },
		StartNS:  func(uint32) (uint64, bool) { return startNS, startOK },
	}
}

func TestOnlyTheProcessTheEventCameFromPasses(t *testing.T) {
	at := Of(&events.Event{PID: 42, CgroupID: 7, Timestamp: 1000})
	for name, c := range map[string]struct {
		cgroup  uint64
		cok     bool
		start   uint64
		sok     bool
		origin  Origin
		same    bool
		lookups int
	}{
		"same process":        {7, true, 1000, true, at, true, 1},
		"another cgroup":      {8, true, 10, true, at, false, 1},
		"started later":       {7, true, 1001, true, at, false, 1},
		"pid free":            {0, false, 0, false, at, true, 1},
		"nothing to compare":  {8, true, 10, true, Origin{PID: 42}, true, 0},
		"cgroup unknown":      {8, true, 10, true, Origin{PID: 42, AtNS: 1000}, true, 1},
		"time of event unset": {7, true, 5000, true, Origin{PID: 42, CgroupID: 7}, true, 1},
	} {
		lookups := 0
		holders := checker(c.cgroup, c.cok, c.start, c.sok, &lookups)
		for range 2 {
			if got := holders.SameProcess(c.origin); got != c.same {
				t.Errorf("%s: same = %v", name, got)
			}
		}
		if lookups != c.lookups {
			t.Errorf("%s: looked the pid up %d times, want %d", name, lookups, c.lookups)
		}
	}
}

func TestThisProcessIsTheOneItsEventsCameFrom(t *testing.T) {
	pid := uint32(os.Getpid())
	start, ok := StartNS(pid)
	if !ok {
		t.Skip("no /proc here")
	}
	now := clock.WallToBPFTimestamp(time.Now())
	if start == 0 || start > now {
		t.Fatalf("started at %v, now %v", start, now)
	}
	if !(&Checker{}).SameProcess(Origin{PID: pid, AtNS: now}) {
		t.Error("refused")
	}
	if (&Checker{}).SameProcess(Origin{PID: pid, AtNS: 1}) {
		t.Error("a process started after the event passed")
	}
}

func TestTheStartOfAProcessLeavesSuspendedTimeOut(t *testing.T) {
	base := t.TempDir()
	config.SetProcBasePath(base)
	t.Cleanup(func() { config.SetProcBasePath("/proc") })
	if err := os.MkdirAll(filepath.Join(base, "9"), 0o750); err != nil {
		t.Fatal(err)
	}
	stat := "9 (app) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1000 0 0"
	if err := os.WriteFile(filepath.Join(base, "9", "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	sinceBoot := ticksToNS(1000, cache.ClockTicks())
	orig := suspendedNS
	t.Cleanup(func() { suspendedNS = orig })
	for suspended, want := range map[uint64]uint64{
		0:                       sinceBoot,
		uint64(4 * time.Second): sinceBoot - uint64(4*time.Second),
		sinceBoot + 1:           0,
	} {
		suspendedNS = func() uint64 { return suspended }
		if got, ok := StartNS(9); !ok || got != want {
			t.Errorf("suspended %d: start %d, %v; want %d", suspended, got, ok, want)
		}
	}
	if _, ok := StartNS(10); ok {
		t.Error("a pid no process holds has a start")
	}
}
