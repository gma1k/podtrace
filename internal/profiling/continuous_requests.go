package profiling

import (
	"container/heap"
	"math"
	"slices"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// Per-request attribution. The receive hook that sees a request arrive marks
// the thread reading it as serving that request, and every on-CPU sample on
// that thread until the reply is written carries the request's correlation
// id: the same Event.CorrelationID its request and response events carry. The
// reply records how long the request took under the same id. The profiler
// joins the two here, so it can answer where the slowest requests spent their
// CPU without guessing from time windows.
//
// The join is exact for runtimes that serve a request on one thread. In Go a
// handler's goroutine can move between threads, so samples taken after it
// moves are not charged to it. In an event loop one thread interleaves many
// requests, so a sample is charged to whichever request that thread last
// read.
const (
	slowRequestQuantile = 0.99

	maxLatenciesPerWorkload = 8192

	maxSampledRequestsPerWorkload = 4096

	maxStacksPerRequest = 256

	maxPendingRequests = 8192

	pendingRequestDrains = 12
)

// RequestProfile is where one workload's slowest requests spent their CPU.
// DisplacedSamples are CPU samples of requests a window did not keep, because
// slower ones held all of its maxSampledRequestsPerWorkload places or all of
// its share of maxWindowRequestBytes.
type RequestProfile struct {
	Quantile              float64      `json:"quantile"`
	ThresholdMilliseconds float64      `json:"thresholdMilliseconds"`
	Requests              int          `json:"requests"`
	SampledRequests       int          `json:"sampledRequests"`
	Samples               int          `json:"samples"`
	DisplacedSamples      int          `json:"displacedSamples,omitempty"`
	Frames                []FrameCount `json:"frames"`
}

// requestKey is a request as the kernel names it: the correlation id is the
// request's start timestamp, so it is paired with the cgroup to keep two
// processes that happen to share one apart.
type requestKey struct {
	cgroupID      uint64
	correlationID uint64
}

// stackCount is one stack of a request and its samples. A request has one or
// two stacks as a rule, for which a map each would cost several times what it
// holds.
type stackCount struct {
	stack stackKey
	count int
}

type pendingRequest struct {
	workload WorkloadKey
	stacks   []stackCount
	drains   int
}

type completion struct {
	workload  WorkloadKey
	latencyNS uint64
}

type sampledRequest struct {
	key       requestKey
	latencyNS uint64
	stacks    []stackCount
}

// requestWindow is one workload's finished requests over one window.
type requestWindow struct {
	latencies        []uint64
	stride           int
	finished         int
	sampled          map[requestKey]*sampledRequest
	slowest          sampledHeap
	displacedSamples int
	bytes            uint64
}

// requestWindowLocked returns a workload's request window in the current
// window, creating it.
func (p *ContinuousProfiler) requestWindowLocked(key WorkloadKey) *requestWindow {
	rw, ok := p.cur.requests[key]
	if ok {
		return rw
	}
	if _, tracked := p.cur.workloads[key]; !tracked && len(p.cur.requests) >= maxProfiledWorkloads {
		return nil
	}
	rw = &requestWindow{sampled: map[requestKey]*sampledRequest{}}
	p.cur.requests[key] = rw
	return rw
}

// sampledHeap is a min-heap of sampled requests by latency.
type sampledHeap []*sampledRequest

func (h sampledHeap) Len() int           { return len(h) }
func (h sampledHeap) Less(i, j int) bool { return h[i].latencyNS < h[j].latencyNS }
func (h sampledHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *sampledHeap) Push(x any)        { *h = append(*h, x.(*sampledRequest)) }

func (h *sampledHeap) Pop() any {
	old := *h
	n := len(old)
	sr := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return sr
}

// countStack charges sc to stacks when they already hold its stack.
func countStack(stacks []stackCount, sc stackCount) bool {
	for i := range stacks {
		if stacks[i].stack == sc.stack {
			stacks[i].count += sc.count
			return true
		}
	}
	return false
}

// requestCost is what keeping a request and its stacks costs.
func requestCost(stacks []stackCount) uint64 {
	cost := uint64(requestEntryOverhead)
	for _, sc := range stacks {
		cost += stackEntryCost(sc.stack)
	}
	return cost
}

func sampleCount(stacks []stackCount) int {
	n := 0
	for _, sc := range stacks {
		n += sc.count
	}
	return n
}

// waitLocked keeps a sample of a request whose reply is still to come.
func (p *ContinuousProfiler) waitLocked(key WorkloadKey, rk requestKey, sc stackCount) {
	pr, waiting := p.pending[rk]
	if waiting && countStack(pr.stacks, sc) {
		return
	}
	if !waiting && len(p.pending) >= maxPendingRequests {
		p.unjoined += safeconv.IntToUint64(sc.count)
		return
	}
	cost := stackEntryCost(sc.stack)
	if !waiting {
		cost += requestEntryOverhead
	}
	if (waiting && len(pr.stacks) >= maxStacksPerRequest) || p.pendingRequestBytes+cost > maxPendingRequestBytes {
		p.dropped += safeconv.IntToUint64(sc.count)
		return
	}
	if !waiting {
		pr = &pendingRequest{workload: key}
		p.pending[rk] = pr
	}
	pr.stacks = append(pr.stacks, sc)
	p.pendingRequestBytes += cost
}

// releasePendingLocked forgets a request still waiting for its reply.
func (p *ContinuousProfiler) releasePendingLocked(rk requestKey, pr *pendingRequest) {
	p.pendingRequestBytes -= requestCost(pr.stacks)
	delete(p.pending, rk)
}

// attributeLocked charges samples to a request.
func (p *ContinuousProfiler) attributeLocked(key WorkloadKey, rk requestKey, sc stackCount) {
	done, ok := p.finished[rk]
	if !ok {
		p.waitLocked(key, rk, sc)
		return
	}
	rw := p.requestWindowLocked(done.workload)
	if rw == nil {
		p.dropped += safeconv.IntToUint64(sc.count)
		return
	}
	p.keepRequestLocked(rw, rk, done.latencyNS, []stackCount{sc})
}

// keepRequestLocked charges stacks to a finished request in rw, the record of
// which it creates when the request is slow enough to have a place.
func (p *ContinuousProfiler) keepRequestLocked(rw *requestWindow, rk requestKey, latencyNS uint64, stacks []stackCount) {
	if sr, ok := rw.sampled[rk]; ok {
		for _, sc := range stacks {
			p.chargeSampledLocked(rw, sr, sc)
		}
		return
	}
	full := len(rw.sampled) >= maxSampledRequestsPerWorkload
	cost := requestCost(stacks)
	if (full && !rw.displaces(latencyNS)) || !p.makeRoomLocked(rw, latencyNS, cost) {
		rw.displacedSamples += sampleCount(stacks)
		return
	}
	if len(rw.sampled) >= maxSampledRequestsPerWorkload {
		p.displaceFastestLocked(rw)
	}
	sr := &sampledRequest{key: rk, latencyNS: latencyNS, stacks: stacks}
	rw.sampled[rk] = sr
	heap.Push(&rw.slowest, sr)
	rw.bytes += cost
	p.cur.requestBytes += cost
}

// chargeSampledLocked charges a sample to a request rw keeps.
func (p *ContinuousProfiler) chargeSampledLocked(rw *requestWindow, sr *sampledRequest, sc stackCount) {
	if countStack(sr.stacks, sc) {
		return
	}
	cost := stackEntryCost(sc.stack)
	if len(sr.stacks) >= maxStacksPerRequest || !p.makeRoomLocked(rw, sr.latencyNS, cost) {
		p.dropped += safeconv.IntToUint64(sc.count)
		return
	}
	sr.stacks = append(sr.stacks, sc)
	rw.bytes += cost
	p.cur.requestBytes += cost
}

// displaces reports whether a request this slow takes the place of the
// fastest one rw keeps.
func (rw *requestWindow) displaces(latencyNS uint64) bool {
	return len(rw.slowest) > 0 && rw.slowest[0].latencyNS < latencyNS
}

// displaceFastestLocked gives up the fastest request rw keeps.
func (p *ContinuousProfiler) displaceFastestLocked(rw *requestWindow) {
	fastest := heap.Pop(&rw.slowest).(*sampledRequest)
	delete(rw.sampled, fastest.key)
	rw.displacedSamples += sampleCount(fastest.stacks)
	cost := requestCost(fastest.stacks)
	rw.bytes -= cost
	p.cur.requestBytes -= cost
}

// makeRoomLocked frees cost bytes of the current window's request budget for
// a request of rw that took latencyNS.
func (p *ContinuousProfiler) makeRoomLocked(rw *requestWindow, latencyNS, cost uint64) bool {
	for p.cur.requestBytes+cost > maxWindowRequestBytes {
		from := rw
		for _, other := range p.cur.requests {
			if other.bytes > from.bytes && other.bytes > rw.bytes+cost && len(other.slowest) > 0 {
				from = other
			}
		}
		if from == rw && !rw.displaces(latencyNS) {
			return false
		}
		p.displaceFastestLocked(from)
	}
	return true
}

// keepLatency counts a finished request and keeps its latency if it falls on
// the current stride.
func (rw *requestWindow) keepLatency(latencyNS uint64) {
	rw.finished++
	if rw.stride == 0 {
		rw.stride = 1
	}
	if rw.finished%rw.stride != 0 {
		return
	}
	if len(rw.latencies) >= maxLatenciesPerWorkload {
		kept := rw.latencies[:0]
		for i := 1; i < len(rw.latencies); i += 2 {
			kept = append(kept, rw.latencies[i])
		}
		rw.latencies = kept
		rw.stride *= 2
		if rw.finished%rw.stride != 0 {
			return
		}
	}
	rw.latencies = append(rw.latencies, latencyNS)
}

// completeLocked records a finished request's latency and joins any samples
// already waiting for it.
func (p *ContinuousProfiler) completeLocked(key WorkloadKey, rk requestKey, latencyNS uint64) {
	rw := p.requestWindowLocked(key)
	pr, waiting := p.pending[rk]
	if waiting {
		p.releasePendingLocked(rk, pr)
	}
	if rw == nil {
		if waiting {
			p.dropped += safeconv.IntToUint64(sampleCount(pr.stacks))
		}
		return
	}
	rw.keepLatency(latencyNS)
	p.finishing[rk] = completion{workload: key, latencyNS: latencyNS}
	if waiting {
		p.keepRequestLocked(rw, rk, latencyNS, pr.stacks)
	}
}

// agePendingLocked gives up on requests whose reply never came, and keeps
// this drain's replies for the next one's late samples.
func (p *ContinuousProfiler) agePendingLocked() {
	for rk, pr := range p.pending {
		pr.drains++
		if pr.drains < pendingRequestDrains {
			continue
		}
		p.unjoined += safeconv.IntToUint64(sampleCount(pr.stacks))
		p.releasePendingLocked(rk, pr)
	}
	p.finished = p.finishing
	p.finishing = map[requestKey]completion{}
}

// Unjoined reports samples charged to a request whose reply was never seen.
func (p *ContinuousProfiler) Unjoined() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.unjoined
}

// slowRequests is one workload's slow requests, before symbolising.
type slowRequests struct {
	threshold uint64
	finished  int
	sampled   int
	samples   int
	displaced int
	stacks    map[stackKey]int
}

func (s *slowRequests) profile(namespace string, names *frameNames) *RequestProfile {
	frames, _ := selfFrames(namespace, s.stacks, names, false)
	return &RequestProfile{
		Quantile:              slowRequestQuantile,
		ThresholdMilliseconds: float64(s.threshold) / 1e6,
		Requests:              s.finished,
		SampledRequests:       s.sampled,
		Samples:               s.samples,
		DisplacedSamples:      s.displaced,
		Frames:                frames,
	}
}

// slowRequestsLocked finds each workload's latency threshold over both
// windows and gathers the stacks of the requests at or above it, copying no
// others.
func (p *ContinuousProfiler) slowRequestsLocked() map[WorkloadKey]*slowRequests {
	out := map[WorkloadKey]*slowRequests{}
	var latencies []uint64
	for _, half := range []*profileWindow{p.prev, p.cur} {
		for key := range half.requests {
			if _, done := out[key]; done {
				continue
			}
			var halves []*requestWindow
			latencies = latencies[:0]
			for _, w := range []*profileWindow{p.prev, p.cur} {
				if rw, ok := w.requests[key]; ok {
					halves = append(halves, rw)
					latencies = append(latencies, rw.latencies...)
				}
			}
			if len(latencies) > 0 {
				out[key] = slowestOf(halves, quantile(latencies, slowRequestQuantile))
			}
		}
	}
	return out
}

// slowestOf gathers the requests of one workload's windows that took at least
// threshold.
func slowestOf(halves []*requestWindow, threshold uint64) *slowRequests {
	s := &slowRequests{threshold: threshold, stacks: map[stackKey]int{}}
	for i, rw := range halves {
		s.finished += rw.finished
		s.displaced += rw.displacedSamples
		for rk, sr := range rw.sampled {
			if sr.latencyNS < threshold {
				continue
			}
			counted := false
			if i > 0 {
				_, counted = halves[0].sampled[rk]
			}
			if !counted {
				s.sampled++
			}
			for _, sc := range sr.stacks {
				s.stacks[sc.stack] += sc.count
				s.samples += sc.count
			}
		}
	}
	return s
}

// quantile is the nearest-rank quantile of a non-empty set of latencies,
// which it sorts.
func quantile(latencies []uint64, q float64) uint64 {
	slices.Sort(latencies)
	rank := int(math.Ceil(q*float64(len(latencies)))) - 1
	return latencies[max(rank, 0)]
}
