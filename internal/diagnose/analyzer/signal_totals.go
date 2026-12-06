package analyzer

import (
	"maps"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
)

// PodRef names the pod an event came from; both fields are "" when the event
// was not attributed to one.
type PodRef struct {
	Namespace string
	Pod       string
}

// PodOf is the pod e came from.
func PodOf(e *events.Event) PodRef {
	if e == nil || e.K8s == nil {
		return PodRef{}
	}
	return PodRef{Namespace: e.K8s.Namespace, Pod: e.K8s.PodName}
}

// maxSignalKeys bounds each map of a SignalTotals. Pool names come from the
// traced workload, so keys past the bound are counted together under
// OtherPods and OtherPools instead of growing the map.
const maxSignalKeys = 1024

// OtherPods and OtherPools are where keys past maxSignalKeys are counted.
var (
	OtherPods  = PodRef{Pod: "(other pods)"}
	OtherPools = "(other pools)"
)

// CopyFailSignal is a pod's unprivileged binds of an AF_ALG "aead" socket:
// the last process that made one, its uid, and how many there were.
type CopyFailSignal struct {
	Process string
	UID     uint64
	Count   int
}

// ResourceKey is one pod's limit of one resource type: 0 CPU, 1 memory, 2 I/O.
type ResourceKey struct {
	Pod  PodRef
	Type uint32
}

// ResourceTotal is what every resource-limit event under one key added up to.
type ResourceTotal struct {
	Count     int
	SumUtil   uint64
	MaxUtil   uint32
	LastUsage uint64
	LastAt    uint64
	Warning   int
	Critical  int
	Emergency int
}

// AvgUtil is the mean utilization percentage of the key's events.
func (r ResourceTotal) AvgUtil() float64 {
	if r.Count == 0 {
		return 0
	}
	return float64(r.SumUtil) / float64(r.Count)
}

// PoolKey is one pod's connection pool.
type PoolKey struct {
	Pod  PodRef
	Pool string
}

// PoolTotal replays every acquire and release of one pool in arrival order:
// how many connections it held, at most and integrated over time.
type PoolTotal struct {
	Acquires      int
	Releases      int
	Current       int
	Peak          int
	HeldNS        float64
	FirstAt       uint64
	LastAt        uint64
	LastAcquireAt uint64
}

// QueueTotal is a pod's acquisitions that queued on an exhausted pool.
type QueueTotal struct {
	Count int
	SumNS uint64
	MaxNS uint64
}

// DescriptorTotal is a pod's opens that returned a descriptor, and its closes.
type DescriptorTotal struct {
	Opened int
	Closed int
}

// SignalTotals holds what a sample of events cannot reproduce: findings a
// single event raises, peaks, and balances that replay acquires against
// releases or opens against closes. A full event buffer keeps each event
// independently, so a rare event can be sampled out and a replayed balance
// becomes a random walk; these are counted from every event instead.
type SignalTotals struct {
	CopyFail    map[PodRef]CopyFailSignal
	Resources   map[ResourceKey]ResourceTotal
	Pools       map[PoolKey]PoolTotal
	PoolQueues  map[PodRef]QueueTotal
	Descriptors map[PodRef]DescriptorTotal
}

// SignalTotalsOf counts evs, for a diagnostician that kept every event.
func SignalTotalsOf(evs []*events.Event) SignalTotals {
	var t SignalTotals
	for _, e := range evs {
		t.Add(e)
	}
	return t
}

// boundedKey is k, or other once m holds maxSignalKeys keys and not k.
func boundedKey[K comparable, V any](m map[K]V, k, other K) K {
	if _, ok := m[k]; ok || len(m) < maxSignalKeys {
		return k
	}
	return other
}

// Add counts e when it carries a signal.
func (t *SignalTotals) Add(e *events.Event) {
	if e == nil {
		return
	}
	switch e.Type {
	case events.EventAFALG:
		t.addCopyFail(e)
	case events.EventResourceLimit:
		t.addResource(e)
	case events.EventPoolAcquire, events.EventPoolRelease:
		t.addPool(e)
	case events.EventPoolExhausted:
		t.addQueue(e)
	case events.EventOpen:
		if e.Error == 0 {
			t.addDescriptor(e, 1, 0)
		}
	case events.EventClose:
		t.addDescriptor(e, 0, 1)
	}
}

func (t *SignalTotals) addCopyFail(e *events.Event) {
	if !e.IsCopyFailSignal() {
		return
	}
	if t.CopyFail == nil {
		t.CopyFail = make(map[PodRef]CopyFailSignal)
	}
	k := boundedKey(t.CopyFail, PodOf(e), OtherPods)
	s := t.CopyFail[k]
	s.Process, s.UID = e.ProcessName, e.Bytes
	s.Count++
	t.CopyFail[k] = s
}

func (t *SignalTotals) addResource(e *events.Event) {
	if t.Resources == nil {
		t.Resources = make(map[ResourceKey]ResourceTotal)
	}
	k := ResourceKey{Pod: PodOf(e), Type: e.TCPState}
	k = boundedKey(t.Resources, k, ResourceKey{Pod: OtherPods, Type: e.TCPState})
	r := t.Resources[k]
	util := safeconv.Int32ToUint32(e.Error)
	r.Count++
	r.SumUtil += uint64(util)
	r.MaxUtil = max(r.MaxUtil, util)
	if e.Timestamp >= r.LastAt {
		r.LastUsage, r.LastAt = e.Bytes, e.Timestamp
	}
	switch {
	case util >= 95:
		r.Emergency++
	case util >= 90:
		r.Critical++
	case util >= 80:
		r.Warning++
	}
	t.Resources[k] = r
}

func (t *SignalTotals) addPool(e *events.Event) {
	if t.Pools == nil {
		t.Pools = make(map[PoolKey]PoolTotal)
	}
	name := e.Target
	if name == "" {
		name = "default"
	}
	k := boundedKey(t.Pools, PoolKey{Pod: PodOf(e), Pool: name}, PoolKey{Pod: OtherPods, Pool: OtherPools})
	p := t.Pools[k]
	switch {
	case p.Acquires+p.Releases == 0:
		p.FirstAt, p.LastAt = e.Timestamp, e.Timestamp
	case e.Timestamp > p.LastAt:
		p.HeldNS += float64(p.Current) * float64(e.Timestamp-p.LastAt)
		p.LastAt = e.Timestamp
	}
	p.FirstAt = min(p.FirstAt, e.Timestamp)
	if e.Type == events.EventPoolAcquire {
		p.Acquires++
		p.Current++
		p.Peak = max(p.Peak, p.Current)
		p.LastAcquireAt = max(p.LastAcquireAt, e.Timestamp)
	} else {
		p.Releases++
		if p.Current > 0 {
			p.Current--
		}
	}
	t.Pools[k] = p
}

func (t *SignalTotals) addQueue(e *events.Event) {
	if t.PoolQueues == nil {
		t.PoolQueues = make(map[PodRef]QueueTotal)
	}
	k := boundedKey(t.PoolQueues, PodOf(e), OtherPods)
	q := t.PoolQueues[k]
	q.Count++
	q.SumNS += e.LatencyNS
	q.MaxNS = max(q.MaxNS, e.LatencyNS)
	t.PoolQueues[k] = q
}

func (t *SignalTotals) addDescriptor(e *events.Event, opened, closed int) {
	if t.Descriptors == nil {
		t.Descriptors = make(map[PodRef]DescriptorTotal)
	}
	k := boundedKey(t.Descriptors, PodOf(e), OtherPods)
	d := t.Descriptors[k]
	d.Opened += opened
	d.Closed += closed
	t.Descriptors[k] = d
}

// Clone copies t, so a caller may read it while events are still added.
func (t SignalTotals) Clone() SignalTotals {
	return SignalTotals{
		CopyFail:    maps.Clone(t.CopyFail),
		Resources:   maps.Clone(t.Resources),
		Pools:       maps.Clone(t.Pools),
		PoolQueues:  maps.Clone(t.PoolQueues),
		Descriptors: maps.Clone(t.Descriptors),
	}
}

// ForPod is the part of t that pod's events added, for a report on one pod
// of several.
func (t SignalTotals) ForPod(pod PodRef) SignalTotals {
	var out SignalTotals
	if s, ok := t.CopyFail[pod]; ok {
		out.CopyFail = map[PodRef]CopyFailSignal{pod: s}
	}
	for k, r := range t.Resources {
		if k.Pod == pod {
			if out.Resources == nil {
				out.Resources = make(map[ResourceKey]ResourceTotal)
			}
			out.Resources[k] = r
		}
	}
	for k, p := range t.Pools {
		if k.Pod == pod {
			if out.Pools == nil {
				out.Pools = make(map[PoolKey]PoolTotal)
			}
			out.Pools[k] = p
		}
	}
	if q, ok := t.PoolQueues[pod]; ok {
		out.PoolQueues = map[PodRef]QueueTotal{pod: q}
	}
	if d, ok := t.Descriptors[pod]; ok {
		out.Descriptors = map[PodRef]DescriptorTotal{pod: d}
	}
	return out
}

// Pods lists every pod t counted a signal for.
func (t SignalTotals) Pods() []PodRef {
	seen := make(map[PodRef]struct{})
	for p := range t.CopyFail {
		seen[p] = struct{}{}
	}
	for k := range t.Resources {
		seen[k.Pod] = struct{}{}
	}
	for k := range t.Pools {
		seen[k.Pod] = struct{}{}
	}
	for p := range t.PoolQueues {
		seen[p] = struct{}{}
	}
	for p := range t.Descriptors {
		seen[p] = struct{}{}
	}
	out := make([]PodRef, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}

// Empty reports whether t counted nothing.
func (t SignalTotals) Empty() bool {
	return len(t.CopyFail) == 0 && len(t.Resources) == 0 && len(t.Pools) == 0 &&
		len(t.PoolQueues) == 0 && len(t.Descriptors) == 0
}

// ResourcePeaks is the highest utilization each resource type reached, in
// any pod.
func (t SignalTotals) ResourcePeaks() map[uint32]int {
	if len(t.Resources) == 0 {
		return nil
	}
	out := make(map[uint32]int)
	for k, r := range t.Resources {
		util := int(r.MaxUtil)
		if current, ok := out[k.Type]; !ok || util > current {
			out[k.Type] = util
		}
	}
	return out
}

// ResourcesByType merges every pod's totals of each resource type.
func (t SignalTotals) ResourcesByType() map[uint32]ResourceTotal {
	out := make(map[uint32]ResourceTotal)
	for k, r := range t.Resources {
		m, ok := out[k.Type]
		if !ok {
			out[k.Type] = r
			continue
		}
		m.Count += r.Count
		m.SumUtil += r.SumUtil
		m.MaxUtil = max(m.MaxUtil, r.MaxUtil)
		if r.LastAt >= m.LastAt {
			m.LastUsage, m.LastAt = r.LastUsage, r.LastAt
		}
		m.Warning += r.Warning
		m.Critical += r.Critical
		m.Emergency += r.Emergency
		out[k.Type] = m
	}
	return out
}

// PoolStats is AnalyzePool over every acquire and release t counted: the
// peak is the busiest pool's, the average sums what every pool held over the
// span from the first event to the last.
func (t SignalTotals) PoolStats() PoolStats {
	var s PoolStats
	var held float64
	var first, last uint64
	started := false
	for _, p := range t.Pools {
		s.TotalAcquires += p.Acquires
		s.TotalReleases += p.Releases
		s.PeakConnections = max(s.PeakConnections, p.Peak)
		held += p.HeldNS
		if !started {
			first, last, started = p.FirstAt, p.LastAt, true
			continue
		}
		first, last = min(first, p.FirstAt), max(last, p.LastAt)
	}
	if s.TotalAcquires > 0 {
		s.ReleaseRatio = float64(s.TotalReleases) / float64(s.TotalAcquires)
	}
	if last > first {
		s.AvgConnections = held / float64(last-first)
	}
	return s
}

// PoolQueue merges every pod's queued acquisitions.
func (t SignalTotals) PoolQueue() QueueTotal {
	var out QueueTotal
	for _, q := range t.PoolQueues {
		out.Count += q.Count
		out.SumNS += q.SumNS
		out.MaxNS = max(out.MaxNS, q.MaxNS)
	}
	return out
}

// DescriptorBalance merges every pod's opens and closes.
func (t SignalTotals) DescriptorBalance() DescriptorTotal {
	var out DescriptorTotal
	for _, d := range t.Descriptors {
		out.Opened += d.Opened
		out.Closed += d.Closed
	}
	return out
}

// SignalTotaler is a diagnostician that counts every event's signals before
// its buffer samples them.
type SignalTotaler interface {
	SignalTotals() SignalTotals
}

// SignalsOf returns d's own totals when it keeps them, else the totals of
// evs, which are then taken to be every event.
func SignalsOf(d any, evs func() []*events.Event) SignalTotals {
	if s, ok := d.(SignalTotaler); ok {
		return s.SignalTotals()
	}
	return SignalTotalsOf(evs())
}
