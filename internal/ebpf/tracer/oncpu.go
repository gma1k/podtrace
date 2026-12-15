package tracer

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/logger"
)

var attachOnCPU = oncpu.Attach

// StartOnCPUSampler attaches the fixed-rate on-CPU sampler to every CPU and
// switches the request-attribution hooks on, returning how many CPUs it runs
// on. Calling it again while it runs is a no-op.
func (t *Tracer) StartOnCPUSampler() (int, error) {
	if t == nil || t.collection == nil {
		return 0, errors.New("on-CPU sampler: no BPF collection loaded")
	}
	t.onCPUMu.Lock()
	defer t.onCPUMu.Unlock()
	if t.onCPUSampler != nil {
		return t.onCPUSampler.CPUs(), nil
	}
	enabled := t.collection.Maps[oncpu.EnabledMapName]
	if enabled == nil {
		return 0, errors.New("on-CPU sampler: the BPF object has no " + oncpu.EnabledMapName + " map")
	}
	prog := t.collection.Programs[oncpu.TaskRegsProgramName]
	if prog == nil {
		prog = t.collection.Programs[oncpu.ProgramName]
	}
	sampler, err := attachOnCPU(prog)
	if err != nil {
		return 0, err
	}
	if err := oncpu.SetFlags(enabled, t.onCPUFlags|oncpu.FlagSampler); err != nil {
		_ = sampler.Close()
		return 0, err
	}
	t.onCPUFlags |= oncpu.FlagSampler
	t.onCPUSampler = sampler
	return sampler.CPUs(), nil
}

// StampRequests switches on stamping every event with the correlation id of
// the request its thread, goroutine or connection is serving, which is what
// the critical path groups events by.
func (t *Tracer) StampRequests() error {
	if t == nil || t.collection == nil {
		return errors.New("request stamping: no BPF collection loaded")
	}
	t.onCPUMu.Lock()
	defer t.onCPUMu.Unlock()
	enabled := t.collection.Maps[oncpu.EnabledMapName]
	if enabled == nil {
		return errors.New("request stamping: the BPF object has no " + oncpu.EnabledMapName + " map")
	}
	if err := oncpu.SetFlags(enabled, t.onCPUFlags|oncpu.FlagRequests); err != nil {
		return err
	}
	t.onCPUFlags |= oncpu.FlagRequests
	return nil
}

// DrainOnCPUSamples reads and clears what the sampler counted since the
// previous drain.
func (t *Tracer) DrainOnCPUSamples() (oncpu.Drained, error) {
	if t == nil || t.collection == nil {
		return oncpu.Drained{}, nil
	}
	maps, err := oncpu.MapsFrom(t.collection.Maps)
	if err != nil {
		return oncpu.Drained{}, err
	}
	t.onCPUDrainMu.Lock()
	defer t.onCPUDrainMu.Unlock()
	return oncpu.Drain(maps, &t.onCPULostSeen)
}

// stopOnCPUSampler detaches the sampler. The request hooks stay on while
// request stamping still needs them.
func (t *Tracer) stopOnCPUSampler() {
	t.onCPUMu.Lock()
	defer t.onCPUMu.Unlock()
	if t.onCPUSampler == nil {
		return
	}
	t.onCPUFlags &^= oncpu.FlagSampler
	if t.collection != nil {
		if enabled := t.collection.Maps[oncpu.EnabledMapName]; enabled != nil {
			_ = oncpu.SetFlags(enabled, t.onCPUFlags)
		}
	}
	_ = t.onCPUSampler.Close()
	t.onCPUSampler = nil
}

// buildIDStacksAvailable reports whether the kernel creates a stack map that
// records build IDs, by creating a one-entry one.
var buildIDStacksAvailable = func() bool {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.StackTrace,
		KeySize:    4,
		ValueSize:  oncpu.BuildIDStackValueSize,
		MaxEntries: 1,
		Flags:      oncpu.BuildIDStackFlags,
	})
	if err != nil {
		return false
	}
	_ = m.Close()
	return true
}

// raiseOnCPUCounts sizes the on-CPU counts map for the node's CPUs, so a
// node with many busy CPUs does not fill it within one drain interval and
// lose every other workload's samples.
func raiseOnCPUCounts(spec *ebpf.CollectionSpec, cpus int) {
	m, ok := spec.Maps[oncpu.CountsMapName]
	if !ok || m.Type != ebpf.Hash {
		return
	}
	if want := oncpu.CountEntriesFor(cpus); m.MaxEntries < want {
		m.MaxEntries = want
	}
}

// recordOnCPUStacksWithBuildIDs makes the sampler's stack map record each
// frame as the build ID of the file it was executing and the offset into it,
// converted by the kernel at the moment of the sample.
func recordOnCPUStacksWithBuildIDs(spec *ebpf.CollectionSpec) bool {
	m, ok := spec.Maps[oncpu.StacksMapName]
	if !ok || m.Type != ebpf.StackTrace {
		return false
	}
	if !buildIDStacksAvailable() {
		logger.Info("Kernel refused a build-ID stack map; on-CPU stacks keep raw addresses, " +
			"so frames of processes that exit before a profile is read stay unnamed")
		return false
	}
	m.Flags |= oncpu.BuildIDStackFlags
	m.ValueSize = oncpu.BuildIDStackValueSize
	logger.Info("On-CPU stacks record build IDs, so frames keep their names after their process exits")
	return true
}

var taskPtRegsAvailable = func() bool {
	return features.HaveProgramHelper(ebpf.PerfEvent, asm.FnTaskPtRegs) == nil
}

// pruneOnCPUTaskRegsIfUnsupported drops the task-regs sampler build on a
// kernel without bpf_task_pt_regs, which would otherwise fail the whole
// collection.
func pruneOnCPUTaskRegsIfUnsupported(spec *ebpf.CollectionSpec) {
	if _, ok := spec.Programs[oncpu.TaskRegsProgramName]; !ok || taskPtRegsAvailable() {
		return
	}
	delete(spec.Programs, oncpu.TaskRegsProgramName)
	logger.Info("Kernel lacks bpf_task_pt_regs (needs 5.15+); the on-CPU sampler will not charge " +
		"a Go request for CPU it spends inside the kernel")
}
