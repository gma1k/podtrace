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

// learnedProcesses remembers the processes already learned from, in two
// generations, so each new process is read once.
type learnedProcesses struct {
	mu       sync.Mutex
	cur, old map[processKey]struct{}
}

// first reports whether process is new, and remembers it.
func (l *learnedProcesses) first(process processKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.cur[process]; ok {
		return false
	}
	_, seen := l.old[process]
	if l.cur == nil || len(l.cur) >= maxRememberedLearnedPIDs {
		l.old, l.cur = l.cur, map[processKey]struct{}{}
	}
	l.cur[process] = struct{}{}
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
	located := p.locatedSamples(samples)
	unknown := func(s scopedSample) bool {
		for _, f := range s.Frames {
			if identified(f) && !names.Known(s.namespace, f.BuildID) {
				return true
			}
		}
		return false
	}

	learned := 0
	considered := map[processKey]struct{}{}
	for _, s := range located {
		if learned >= maxLearnedPIDsPerDrain {
			break
		}
		process := processKey{pid: s.PID, cgroupID: s.CgroupID}
		if _, done := considered[process]; done {
			continue
		}
		considered[process] = struct{}{}
		if p.learned.first(process) || unknown(s) {
			learned++
			names.Learn(s.namespace, s.CgroupID, s.PID)
		}
	}

	cgroups := map[uint64]string{}
	for _, s := range located {
		if len(cgroups) >= maxLearnedCgroupsPerDrain {
			break
		}
		if _, done := cgroups[s.CgroupID]; !done && unknown(s) {
			cgroups[s.CgroupID] = s.namespace
		}
	}
	if len(cgroups) > 0 {
		names.LearnCgroups(cgroups)
	}

	type scopedFrame struct {
		namespace string
		frame     stackFrame
	}
	primed := map[scopedFrame]struct{}{}
	for _, s := range located {
		for _, f := range s.Frames {
			if !identified(f) {
				continue
			}
			frame := scopedFrame{namespace: s.namespace, frame: stackFrame{located: true, buildID: f.BuildID, addr: f.Address}}
			if _, done := primed[frame]; done {
				continue
			}
			if len(primed) >= maxPrimedFramesPerDrain {
				return
			}
			primed[frame] = struct{}{}
			names.Name(s.namespace, f.BuildID, f.Address)
		}
	}
}

// scopedSample is a sample and the namespace of the workload it belongs to.
type scopedSample struct {
	oncpu.Sample
	namespace string
}

// locatedSamples picks the samples with build-ID frames that belong to a known
// workload.
func (p *ContinuousProfiler) locatedSamples(samples []oncpu.Sample) []scopedSample {
	type owner struct {
		key   WorkloadKey
		known bool
	}
	owners := map[uint64]owner{}
	var out []scopedSample
	for _, s := range samples {
		if !hasBuildIDFrame(s) {
			continue
		}
		o, seen := owners[s.CgroupID]
		if !seen {
			o.key, o.known = p.workloadOfCgroup(s.CgroupID)
			owners[s.CgroupID] = o
		}
		if o.known {
			out = append(out, scopedSample{Sample: s, namespace: o.key.Namespace})
		}
	}
	return out
}

// identified reports whether a frame's build ID can be learned: one of all
// zeros names no particular file.
func identified(f oncpu.Frame) bool {
	return f.HasBuildID && f.BuildID != [oncpu.BuildIDSize]byte{}
}

func hasBuildIDFrame(s oncpu.Sample) bool {
	for _, f := range s.Frames {
		if identified(f) {
			return true
		}
	}
	return false
}
