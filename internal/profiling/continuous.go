package profiling

import (
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/clock"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
	"github.com/gma1k/podtrace/internal/sanitize"
)

// Continuous profiling here is not the pprof fetch Handler performs. Handler
// needs a pod IP, a pprof port and a Go runtime willing to serve one, which is
// why it only ever ran inside a session an operator asked for.
const (
	defaultProfileWindow = 5 * time.Minute

	maxProfiledWorkloads = 200

	maxStacksPerWorkload = 4096

	maxFrameLookups = 16384

	maxFrameNameBytes = 4 << 10
)

// Byte bounds on the stacks the profiler keeps, over both windows.
const (
	maxWorkloadStackBytes = 192 << 20

	maxWindowRequestBytes = 24 << 20

	maxPendingRequestBytes = 16 << 20

	maxRequestStackBytes = 2*maxWindowRequestBytes + maxPendingRequestBytes

	stackEntryOverhead = 96

	requestEntryOverhead = 160
)

// stackEntryCost is what keeping one counted stack costs: its frames and the
// slot that holds them.
func stackEntryCost(s stackKey) uint64 {
	return uint64(len(s.frames)) + stackEntryOverhead
}

// ProfileSource names where a profile's stacks came from.
type ProfileSource string

const (
	SourceOnCPU       ProfileSource = "on-cpu"
	SourceSchedSwitch ProfileSource = "sched-switch"
)

// WorkloadKey identifies the workload a profile belongs to.
type WorkloadKey struct {
	Namespace string
	Workload  string
}

// WorkloadProfile is one workload's hot functions over the current window.
type WorkloadProfile struct {
	Namespace string        `json:"namespace"`
	Workload  string        `json:"workload"`
	Source    ProfileSource `json:"source"`
	Samples   int           `json:"samples"`
	Frames    []FrameCount  `json:"frames"`

	SchedulerFrames int `json:"schedulerFrames"`

	SlowRequests *RequestProfile `json:"slowRequests,omitempty"`
}

// stackKey is one whole user stack, innermost frame first.
type stackKey struct {
	pid      uint32
	cgroupID uint64
	frames   string
}

// stackFrame is one frame of a stack: an offset into the file carrying
// buildID when it is located, otherwise a raw instruction pointer.
type stackFrame struct {
	located bool
	buildID stacktrace.BuildID
	addr    uint64
}

// How a frame is encoded in a stackKey: a tag byte, then the address, after
// the build ID for a located frame.
const (
	frameTagAddress = 0
	frameTagLocated = 1

	addressFrameBytes = 1 + 8
	locatedFrameBytes = 1 + stacktrace.BuildIDSize + 8
)

func newStackKey(pid uint32, cgroupID uint64, addrs []uint64) (stackKey, bool) {
	frames := make([]stackFrame, len(addrs))
	for i, addr := range addrs {
		frames[i] = stackFrame{addr: addr}
	}
	return newFramesKey(pid, cgroupID, frames)
}

// newSampledStackKey keys a stack the sampler drained, with build IDs when
// its stack map records them.
func newSampledStackKey(s oncpu.Sample) (stackKey, bool) {
	if len(s.Frames) == 0 {
		return newStackKey(s.PID, s.CgroupID, s.Stack)
	}
	frames := make([]stackFrame, len(s.Frames))
	for i, f := range s.Frames {
		frames[i] = stackFrame{addr: f.Address}
		if f.HasBuildID {
			frames[i].located, frames[i].buildID = true, f.BuildID
		}
	}
	return newFramesKey(s.PID, s.CgroupID, frames)
}

func newFramesKey(pid uint32, cgroupID uint64, frames []stackFrame) (stackKey, bool) {
	buf := make([]byte, 0, locatedFrameBytes*min(len(frames), config.MaxStackDepth))
	n := 0
	located := true
	for _, f := range frames {
		if n >= config.MaxStackDepth {
			break
		}
		if f.located {
			buf = append(buf, frameTagLocated)
			buf = append(buf, f.buildID[:]...)
		} else {
			if f.addr == 0 {
				continue
			}
			buf = append(buf, frameTagAddress)
			located = false
		}
		buf = binary.LittleEndian.AppendUint64(buf, f.addr)
		n++
	}
	if n == 0 {
		return stackKey{}, false
	}
	if located {
		pid, cgroupID = 0, 0
	}
	return stackKey{pid: pid, cgroupID: cgroupID, frames: string(buf)}, true
}

// stackFrames decodes the key's frames.
func (k stackKey) stackFrames() []stackFrame {
	var out []stackFrame
	for rest := k.frames; len(rest) > 0; {
		var f stackFrame
		if rest[0] == frameTagLocated && len(rest) >= locatedFrameBytes {
			f.located = true
			copy(f.buildID[:], rest[1:1+stacktrace.BuildIDSize])
			f.addr = binary.LittleEndian.Uint64([]byte(rest[1+stacktrace.BuildIDSize : locatedFrameBytes]))
			rest = rest[locatedFrameBytes:]
		} else if rest[0] == frameTagAddress && len(rest) >= addressFrameBytes {
			f.addr = binary.LittleEndian.Uint64([]byte(rest[1:addressFrameBytes]))
			rest = rest[addressFrameBytes:]
		} else {
			break
		}
		out = append(out, f)
	}
	return out
}

// workloadStacks is one workload's stacks in one window.
type workloadStacks struct {
	stacks  map[stackKey]int
	samples int
}

// profileWindow is everything captured over one window.
type profileWindow struct {
	workloads map[WorkloadKey]*workloadStacks
	requests  map[WorkloadKey]*requestWindow
	seen      capturedAt

	namespaces map[string]int

	workloadStackBytes uint64
	requestBytes       uint64
}

func newProfileWindow() *profileWindow {
	return &profileWindow{
		workloads:  map[WorkloadKey]*workloadStacks{},
		requests:   map[WorkloadKey]*requestWindow{},
		seen:       capturedAt{},
		namespaces: map[string]int{},
	}
}

// ContinuousProfiler is a tracer.Exporter that keeps a rolling CPU profile per
// workload.
type ContinuousProfiler struct {
	mu sync.Mutex

	cur  *profileWindow
	prev *profileWindow

	source ProfileSource

	pending   map[requestKey]*pendingRequest
	finishing map[requestKey]completion
	finished  map[requestKey]completion

	rotatedAt time.Time
	window    time.Duration

	newResolver func() FrameResolver
	buildIDs    BuildIDNamer
	learned     learnedProcesses
	lookup      MetadataLookup
	now         func() time.Time

	symbolizeMu sync.Mutex

	dropped  uint64
	unjoined uint64

	pendingRequestBytes uint64
}

// BuildIDNamer names frames the sampler captured as a build ID and an offset
// into the file carrying it, learning which file that is from live processes.
type BuildIDNamer interface {
	Known(scope string, id stacktrace.BuildID) bool
	Learn(scope string, cgroupID uint64, pid uint32)
	LearnCgroups(cgroups map[uint64]string)
	Name(scope string, id stacktrace.BuildID, offset uint64) string
	Describe(scope string, id stacktrace.BuildID, offset uint64) string
}

// UseBuildIDs names the sampler's build-ID frames with names.
func (p *ContinuousProfiler) UseBuildIDs(names BuildIDNamer) {
	if p == nil {
		return
	}
	p.buildIDs = names
}

// MetadataLookup resolves a cgroup id to the workload that owns it.
type MetadataLookup func(cgroupID uint64) (events.K8sMetadata, bool)

// NewContinuousProfiler builds a profiler.
func NewContinuousProfiler(newResolver func() FrameResolver, lookup MetadataLookup) *ContinuousProfiler {
	return &ContinuousProfiler{
		cur:         newProfileWindow(),
		prev:        newProfileWindow(),
		source:      SourceSchedSwitch,
		pending:     map[requestKey]*pendingRequest{},
		finishing:   map[requestKey]completion{},
		finished:    map[requestKey]completion{},
		window:      defaultProfileWindow,
		newResolver: newResolver,
		lookup:      lookup,
		now:         time.Now,
		rotatedAt:   time.Now(),
	}
}

// workloadOf resolves the workload an event belongs to, preferring metadata
// already on the event and falling back to the cgroup lookup.
func (p *ContinuousProfiler) workloadOf(e *events.Event) (WorkloadKey, bool) {
	if e.K8s != nil && !e.K8s.IsZero() {
		return keyOf(*e.K8s)
	}
	return p.workloadOfCgroup(e.CgroupID)
}

func (p *ContinuousProfiler) workloadOfCgroup(cgroupID uint64) (WorkloadKey, bool) {
	if p.lookup == nil {
		return WorkloadKey{}, false
	}
	meta, ok := p.lookup(cgroupID)
	if !ok {
		return WorkloadKey{}, false
	}
	return keyOf(meta)
}

func keyOf(meta events.K8sMetadata) (WorkloadKey, bool) {
	if meta.Namespace == "" || meta.WorkloadName == "" {
		return WorkloadKey{}, false
	}
	return WorkloadKey{Namespace: meta.Namespace, Workload: meta.WorkloadName}, true
}

func (p *ContinuousProfiler) Name() string { return "continuous-profiler" }

func (p *ContinuousProfiler) Close(context.Context) error { return nil }

// Export folds the sched_switch stacks in one batch of events into the current
// window.
func (p *ContinuousProfiler) Export(_ context.Context, batch []*events.Event) error {
	if p == nil {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.source != SourceSchedSwitch {
		return nil
	}
	p.rotateLocked()

	for _, e := range batch {
		if e == nil || e.Type != events.EventSchedSwitch || len(e.Stack) == 0 {
			continue
		}
		key, ok := p.workloadOf(e)
		if !ok {
			continue
		}
		stack, ok := newStackKey(e.PID, e.CgroupID, e.Stack)
		if !ok {
			continue
		}
		p.addStackLocked(key, stack, 1, e.Timestamp)
	}
	return nil
}

// addStackLocked counts n samples of one stack, captured at atNS in
// bpf_ktime_get_ns nanoseconds, against a workload, reporting whether the
// workload is tracked.
func (p *ContinuousProfiler) addStackLocked(key WorkloadKey, stack stackKey, n int, atNS uint64) bool {
	ws, seen := p.cur.workloads[key]
	if !seen {
		if !p.admitWorkloadLocked(key.Namespace) {
			p.dropped += safeconv.IntToUint64(n)
			return false
		}
		ws = &workloadStacks{stacks: map[stackKey]int{}}
		p.cur.workloads[key] = ws
		p.cur.namespaces[key.Namespace]++
	}
	ws.samples += n
	if _, seen := ws.stacks[stack]; !seen {
		cost := stackEntryCost(stack)
		if len(ws.stacks) >= maxStacksPerWorkload || p.workloadStackBytesLocked()+cost > maxWorkloadStackBytes {
			p.dropped += safeconv.IntToUint64(n)
			return true
		}
		p.cur.workloadStackBytes += cost
	}
	ws.stacks[stack] += n
	if stack.pid != 0 {
		p.cur.seen.note(stack.pid, stack.cgroupID, atNS)
	}
	return true
}

func (p *ContinuousProfiler) workloadStackBytesLocked() uint64 {
	return p.prev.workloadStackBytes + p.cur.workloadStackBytes
}

// admitWorkloadLocked reports whether the current window can take one more
// workload of namespace.
func (p *ContinuousProfiler) admitWorkloadLocked(namespace string) bool {
	w := p.cur
	if len(w.workloads) < maxProfiledWorkloads {
		return true
	}
	namespaces := len(w.namespaces)
	if w.namespaces[namespace] == 0 {
		namespaces++
	}
	share := max(maxProfiledWorkloads/namespaces, 1)
	if w.namespaces[namespace] >= share {
		return false
	}
	victim, most := "", share
	for ns, n := range w.namespaces {
		if n > most || (n == most && n > share && ns < victim) {
			victim, most = ns, n
		}
	}
	if most <= share {
		return false
	}
	var evict WorkloadKey
	var least *workloadStacks
	for key, ws := range w.workloads {
		if key.Namespace != victim {
			continue
		}
		if least == nil || ws.samples < least.samples || (ws.samples == least.samples && key.Workload > evict.Workload) {
			evict, least = key, ws
		}
	}
	p.evictWorkloadLocked(evict, least)
	return true
}

// evictWorkloadLocked gives up a workload's stacks and requests in the
// current window, counting its samples as dropped.
func (p *ContinuousProfiler) evictWorkloadLocked(key WorkloadKey, ws *workloadStacks) {
	w := p.cur
	for s := range ws.stacks {
		w.workloadStackBytes -= stackEntryCost(s)
	}
	p.dropped += safeconv.IntToUint64(ws.samples)
	delete(w.workloads, key)
	w.namespaces[key.Namespace]--
	if rw, ok := w.requests[key]; ok {
		w.requestBytes -= rw.bytes
		delete(w.requests, key)
	}
}

// rotateLocked ages the window on, discarding what is now two windows old.
func (p *ContinuousProfiler) rotateLocked() {
	now := p.now()
	if now.Sub(p.rotatedAt) < p.window {
		return
	}
	p.prev = p.cur
	p.cur = newProfileWindow()
	p.rotatedAt = now
}

// IngestOnCPU folds one drain of the on-CPU sampler into the current window.

func (p *ContinuousProfiler) IngestOnCPU(d oncpu.Drained) {
	if p == nil {
		return
	}
	p.learnBuildIDs(d.Samples)

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.source != SourceOnCPU {
		p.source = SourceOnCPU
		p.cur = newProfileWindow()
		p.prev = newProfileWindow()
		p.rotatedAt = p.now()
	}
	p.rotateLocked()

	drainedAt := clock.WallToBPFTimestamp(p.now())
	for _, s := range d.Samples {
		key, ok := p.workloadOfCgroup(s.CgroupID)
		if !ok {
			continue
		}
		stack, ok := newSampledStackKey(s)
		if !ok {
			continue
		}
		n := clampCount(s.Count)
		if !p.addStackLocked(key, stack, n, drainedAt) || s.CorrelationID == 0 {
			continue
		}
		p.attributeLocked(key, requestKey{cgroupID: s.CgroupID, correlationID: s.CorrelationID}, stackCount{stack: stack, count: n})
	}
	for _, c := range d.Completions {
		key, ok := p.workloadOfCgroup(c.CgroupID)
		if !ok {
			continue
		}
		p.completeLocked(key, requestKey{cgroupID: c.CgroupID, correlationID: c.CorrelationID}, c.LatencyNS)
	}
	p.agePendingLocked()
}

func clampCount(c uint64) int {
	const maxCount = 1 << 31
	if c > maxCount {
		return maxCount
	}
	return int(c)
}

// Source reports where the profiler's stacks currently come from.
func (p *ContinuousProfiler) Source() ProfileSource {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.source
}

// mergedStacks is one workload's stacks over both windows.
type mergedStacks struct {
	stacks  map[stackKey]int
	samples int
}

// mergeLocked folds both windows into one set of stacks per workload.
func (p *ContinuousProfiler) mergeLocked() map[WorkloadKey]*mergedStacks {
	merged := map[WorkloadKey]*mergedStacks{}
	for _, half := range []*profileWindow{p.prev, p.cur} {
		for key, ws := range half.workloads {
			into, ok := merged[key]
			if !ok {
				into = &mergedStacks{stacks: make(map[stackKey]int, len(ws.stacks))}
				merged[key] = into
			}
			into.samples += ws.samples
			for s, c := range ws.stacks {
				into.stacks[s] += c
			}
		}
	}
	return merged
}

// seenLocked is when each process was last captured over both windows.
func (p *ContinuousProfiler) seenLocked() capturedAt {
	seen := make(capturedAt, len(p.prev.seen)+len(p.cur.seen))
	for _, half := range []*profileWindow{p.prev, p.cur} {
		for k, at := range half.seen {
			seen.note(k.pid, k.cgroupID, at)
		}
	}
	return seen
}

// Snapshot symbolises and returns the hot functions of every tracked workload.
func (p *ContinuousProfiler) Snapshot(ctx context.Context) []WorkloadProfile {
	if p == nil {
		return nil
	}

	p.mu.Lock()
	source := p.source
	merged := p.mergeLocked()
	slow := p.slowRequestsLocked()
	seen := p.seenLocked()
	p.mu.Unlock()

	p.symbolizeMu.Lock()
	defer p.symbolizeMu.Unlock()
	names := p.newFrameNames(ctx, seen)

	skipScheduler := source == SourceSchedSwitch
	out := make([]WorkloadProfile, 0, len(merged))
	for key, m := range merged {
		hot, hidden := selfFrames(key.Namespace, m.stacks, names, skipScheduler)
		wp := WorkloadProfile{
			Namespace:       key.Namespace,
			Workload:        key.Workload,
			Source:          source,
			Samples:         m.samples,
			Frames:          hot,
			SchedulerFrames: hidden,
		}
		if s, ok := slow[key]; ok {
			wp.SlowRequests = s.profile(key.Namespace, names)
		}
		out = append(out, wp)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Workload < out[j].Workload
	})
	return out
}

// Dropped reports samples refused because a bound was reached, so a node that
// is silently profiling only part of its workloads can say so.
func (p *ContinuousProfiler) Dropped() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped
}

// frameNames symbolises frames for one snapshot, remembering each answer
// and giving up on new frames once the lookup budget is spent.
type frameNames struct {
	ctx      context.Context
	resolver FrameResolver
	buildIDs BuildIDNamer
	seen     capturedAt
	memo     map[frameMemoKey]string
	budget   int
}

// frameMemoKey is one frame as frameNames remembers it: a located frame with
// the namespace it ran in, a raw address with the process it came from.
type frameMemoKey struct {
	namespace string
	pid       uint32
	cgroupID  uint64
	frame     stackFrame
}

// newFrameNames must be called with symbolizeMu held.
func (p *ContinuousProfiler) newFrameNames(ctx context.Context, seen capturedAt) *frameNames {
	f := &frameNames{ctx: ctx, seen: seen, buildIDs: p.buildIDs, memo: map[frameMemoKey]string{}, budget: maxFrameLookups}
	if p.newResolver != nil {
		f.resolver = p.newResolver()
	}
	return f
}

// name symbolises one frame of stack s, sampled in namespace.
func (f *frameNames) name(namespace string, s stackKey, frame stackFrame) string {
	key := frameMemoKey{frame: frame}
	if frame.located {
		key.namespace = namespace
	} else {
		key.pid, key.cgroupID = s.pid, s.cgroupID
	}
	if n, ok := f.memo[key]; ok {
		return n
	}
	var n string
	switch {
	case frame.located && f.buildIDs == nil:
		n = fmt.Sprintf("[build-id %x]+0x%x", frame.buildID[:4], frame.addr)
	case frame.located && f.budget > 0:
		f.budget--
		n = f.buildIDs.Name(namespace, frame.buildID, frame.addr)
	case frame.located:
		n = f.buildIDs.Describe(namespace, frame.buildID, frame.addr)
	case f.resolver != nil && f.budget > 0:
		f.budget--
		n = f.resolver.ResolveFrame(f.ctx, f.seen.origin(s.pid, s.cgroupID), frame.addr)
	}
	if n == "" {
		n = fmt.Sprintf("0x%x", frame.addr)
	}
	n = sanitize.Truncate(n, maxFrameNameBytes)
	f.memo[key] = n
	return n
}

// rankedStacks orders stacks busiest first, with a stable order for ties.
func rankedStacks(stacks map[stackKey]int) []stackKey {
	out := make([]stackKey, 0, len(stacks))
	for s := range stacks {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if stacks[out[i]] != stacks[out[j]] {
			return stacks[out[i]] > stacks[out[j]]
		}
		if out[i].pid != out[j].pid {
			return out[i].pid < out[j].pid
		}
		if out[i].cgroupID != out[j].cgroupID {
			return out[i].cgroupID < out[j].cgroupID
		}
		return out[i].frames < out[j].frames
	})
	return out
}

// selfFrames charges each sample of a workload in namespace to the function it
// was executing and returns the hottest.
func selfFrames(namespace string, stacks map[stackKey]int, names *frameNames, skipScheduler bool) ([]FrameCount, int) {
	counts := map[string]int{}
	hidden := 0
	for _, s := range rankedStacks(stacks) {
		c := stacks[s]
		chosen := ""
		skipped := false
		for _, frame := range s.stackFrames() {
			n := names.name(namespace, s, frame)
			if skipScheduler && isSchedulerFrame(n) {
				skipped = true
				continue
			}
			chosen = n
			break
		}
		if skipped {
			hidden += c
		}
		if chosen != "" {
			counts[chosen] += c
		}
	}

	out := make([]FrameCount, 0, len(counts))
	for n, c := range counts {
		out = append(out, FrameCount{Frame: n, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Frame < out[j].Frame
	})
	if len(out) > maxReportedFrames {
		out = out[:maxReportedFrames]
	}
	return out, hidden
}
