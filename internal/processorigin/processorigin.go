// Package processorigin tells whether the process holding a pid now is the one
// an event came from. A report reads /proc/<pid> long after the events it
// describes, when the pid may belong to another process, of another tenant.
package processorigin

import (
	"github.com/gma1k/podtrace/internal/clock"
	"github.com/gma1k/podtrace/internal/ebpf/cache"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/proccgroup"
	"github.com/gma1k/podtrace/internal/procfs"
)

// suspendedNS is how long the node has spent suspended since it booted.
var suspendedNS = clock.SuspendedNS

// Origin is a process as an event saw it: its pid, the cgroup it was in, and
// when, in bpf_ktime_get_ns nanoseconds.
type Origin struct {
	PID      uint32
	CgroupID uint64
	AtNS     uint64
}

// Of is the process e came from.
func Of(e *events.Event) Origin {
	return Origin{PID: e.PID, CgroupID: e.CgroupID, AtNS: e.Timestamp}
}

// StartNS reports when the process now holding pid started, on the clock of
// bpf_ktime_get_ns. /proc counts from boot with suspended time included and
// that clock leaves it out, so the time the node spent suspended is taken off.
func StartNS(pid uint32) (uint64, bool) {
	ticks, ok := procfs.StartTicks(pid)
	if !ok {
		return 0, false
	}
	sinceBoot, suspended := ticksToNS(ticks, cache.ClockTicks()), suspendedNS()
	if sinceBoot <= suspended {
		return 0, true
	}
	return sinceBoot - suspended, true
}

// ticksToNS converts clock ticks to nanoseconds without overflowing.
func ticksToNS(ticks, hz uint64) uint64 {
	if hz == 0 {
		return 0
	}
	return ticks/hz*1e9 + ticks%hz*1e9/hz
}

// identity is what /proc says about the process now holding a pid.
type identity struct {
	cgroupID uint64
	cgroupOK bool
	startNS  uint64
	startOK  bool
}

// Checker answers for one report, looking each pid up once.
type Checker struct {
	CgroupID func(pid uint32) (uint64, bool)
	StartNS  func(pid uint32) (uint64, bool)

	seen map[uint32]identity
}

func (c *Checker) identity(pid uint32) identity {
	if id, ok := c.seen[pid]; ok {
		return id
	}
	cgroupID, startNS := c.CgroupID, c.StartNS
	if cgroupID == nil {
		cgroupID = proccgroup.ID
	}
	if startNS == nil {
		startNS = StartNS
	}
	var id identity
	id.cgroupID, id.cgroupOK = cgroupID(pid)
	id.startNS, id.startOK = startNS(pid)
	if c.seen == nil {
		c.seen = make(map[uint32]identity)
	}
	c.seen[pid] = id
	return id
}

// SameProcess reports whether the process now holding origin's pid may be the
// one origin describes: in the same cgroup, and started no later.
func (c *Checker) SameProcess(origin Origin) bool {
	if origin.CgroupID == 0 && origin.AtNS == 0 {
		return true
	}
	id := c.identity(origin.PID)
	if origin.CgroupID != 0 && id.cgroupOK && id.cgroupID != origin.CgroupID {
		return false
	}
	if origin.AtNS != 0 && id.startOK && id.startNS > origin.AtNS {
		return false
	}
	return true
}
