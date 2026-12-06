package profiling

import (
	"sync"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
)

// Bounds on the build-ID learning one drain does.
const (
	maxLearnedPIDsPerDrain    = 64
	maxLearnedCgroupsPerDrain = 16
	maxPrimedFramesPerDrain   = 4096
	maxRememberedLearnedPIDs  = 4096
)

// learnedPIDs remembers the processes already learned from, in two
// generations, so each new process is read once.
type learnedPIDs struct {
	mu       sync.Mutex
	cur, old map[uint32]struct{}
}

// first reports whether pid is new, and remembers it.
func (l *learnedPIDs) first(pid uint32) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.cur[pid]; ok {
		return false
	}
	_, seen := l.old[pid]
	if l.cur == nil || len(l.cur) >= maxRememberedLearnedPIDs {
		l.old, l.cur = l.cur, map[uint32]struct{}{}
	}
	l.cur[pid] = struct{}{}
	return !seen
}

// learnBuildIDs teaches the namer the files a drain's frames ran in while the
// processes that ran them may still be alive, from the sampled processes
// first and then from the others in their cgroups, and names the frames
// then: a frame whose process exits before the profile is read keeps the
// name it was given here.
func (p *ContinuousProfiler) learnBuildIDs(samples []oncpu.Sample) {
	names := p.buildIDs
	if names == nil {
		return
	}
	unknown := func(s oncpu.Sample) bool {
		for _, f := range s.Frames {
			if f.HasBuildID && !names.Known(f.BuildID) {
				return true
			}
		}
		return false
	}

	learned := map[uint32]struct{}{}
	for _, s := range samples {
		if len(learned) >= maxLearnedPIDsPerDrain {
			break
		}
		if _, done := learned[s.PID]; done || !hasBuildIDFrame(s) {
			continue
		}
		learned[s.PID] = struct{}{}
		if p.learned.first(s.PID) || unknown(s) {
			names.Learn(s.PID)
		}
	}

	cgroups := map[uint64]struct{}{}
	for _, s := range samples {
		if len(cgroups) >= maxLearnedCgroupsPerDrain {
			break
		}
		if _, done := cgroups[s.CgroupID]; done || !unknown(s) {
			continue
		}
		cgroups[s.CgroupID] = struct{}{}
		names.LearnCgroup(s.CgroupID)
	}

	primed := map[stackFrame]struct{}{}
	for _, s := range samples {
		for _, f := range s.Frames {
			if !f.HasBuildID {
				continue
			}
			frame := stackFrame{buildID: f.BuildID, addr: f.Address}
			if _, done := primed[frame]; done {
				continue
			}
			if len(primed) >= maxPrimedFramesPerDrain {
				return
			}
			primed[frame] = struct{}{}
			names.Name(f.BuildID, f.Address)
		}
	}
}

func hasBuildIDFrame(s oncpu.Sample) bool {
	for _, f := range s.Frames {
		if f.HasBuildID {
			return true
		}
	}
	return false
}
