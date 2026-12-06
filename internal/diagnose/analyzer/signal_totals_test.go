package analyzer

import (
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func onPod(e *events.Event, namespace, pod string) *events.Event {
	e.K8s = &events.K8sMetadata{Namespace: namespace, PodName: pod}
	return e
}

func copyFailBind(uid uint64) *events.Event {
	return &events.Event{Type: events.EventAFALG, Target: "aead", Bytes: uid, ProcessName: "exploit"}
}

func TestPodOf(t *testing.T) {
	if got := PodOf(nil); got != (PodRef{}) {
		t.Fatalf("PodOf(nil) = %+v", got)
	}
	if got := PodOf(&events.Event{}); got != (PodRef{}) {
		t.Fatalf("PodOf(no K8s) = %+v", got)
	}
	if got := PodOf(onPod(&events.Event{}, "ns", "p")); got != (PodRef{Namespace: "ns", Pod: "p"}) {
		t.Fatalf("PodOf = %+v", got)
	}
}

func TestOnlyUnprivilegedAEADBindsAreCopyFailSignals(t *testing.T) {
	var s SignalTotals
	s.Add(nil)
	s.Add(onPod(copyFailBind(1000), "ns", "a"))
	s.Add(onPod(copyFailBind(1001), "ns", "a"))
	s.Add(onPod(copyFailBind(0), "ns", "b"))
	s.Add(onPod(&events.Event{Type: events.EventAFALG, Target: "hash", Bytes: 1000}, "ns", "c"))
	if len(s.CopyFail) != 1 {
		t.Fatalf("CopyFail = %+v, want only pod a", s.CopyFail)
	}
	got := s.CopyFail[PodRef{Namespace: "ns", Pod: "a"}]
	if got != (CopyFailSignal{Process: "exploit", UID: 1001, Count: 2}) {
		t.Fatalf("pod a = %+v", got)
	}
}

func TestResourceTotalsKeepPeakAverageLatestUsageAndSeverities(t *testing.T) {
	var s SignalTotals
	for i, util := range []int32{50, 85, 92, 97, -3} {
		s.Add(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 1, Error: util, Bytes: uint64(i + 1), Timestamp: uint64(10 - i)}, "ns", "a"))
	}
	s.Add(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 1, Error: 60, Bytes: 99, Timestamp: 100}, "ns", "b"))
	a := s.Resources[ResourceKey{Pod: PodRef{Namespace: "ns", Pod: "a"}, Type: 1}]
	if a.Count != 5 || a.MaxUtil != 97 || a.SumUtil != 324 || a.LastUsage != 1 || a.LastAt != 10 {
		t.Fatalf("pod a = %+v", a)
	}
	if a.Warning != 1 || a.Critical != 1 || a.Emergency != 1 {
		t.Fatalf("pod a severities = %+v", a)
	}
	if got := a.AvgUtil(); got != 64.8 {
		t.Fatalf("AvgUtil = %v", got)
	}
	if got := (ResourceTotal{}).AvgUtil(); got != 0 {
		t.Fatalf("empty AvgUtil = %v", got)
	}
	merged := s.ResourcesByType()[1]
	if merged.Count != 6 || merged.MaxUtil != 97 || merged.LastUsage != 99 || merged.Emergency != 1 {
		t.Fatalf("merged = %+v", merged)
	}
	if peaks := s.ResourcePeaks(); len(peaks) != 1 || peaks[1] != 97 {
		t.Fatalf("peaks = %v", peaks)
	}
	if (SignalTotals{}).ResourcePeaks() != nil {
		t.Fatal("peaks of nothing are not nil")
	}
}

func TestResourcesByTypeKeepsTheLatestUsageAcrossPods(t *testing.T) {
	var s SignalTotals
	s.Add(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 2, Error: 10, Bytes: 7, Timestamp: 50}, "ns", "late"))
	s.Add(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 2, Error: 90, Bytes: 3, Timestamp: 5}, "ns", "early"))
	for i := 0; i < 20; i++ {
		got := s.ResourcesByType()[2]
		if got.LastUsage != 7 || got.MaxUtil != 90 || got.Count != 2 || got.Critical != 1 {
			t.Fatalf("merged = %+v", got)
		}
	}
}

func poolEvent(typ events.EventType, pool string, ts uint64) *events.Event {
	return &events.Event{Type: typ, Target: pool, Timestamp: ts}
}

func TestPoolOccupancyIsExactNoMatterHowManyCycles(t *testing.T) {
	var s SignalTotals
	ts := uint64(1000)
	for i := 0; i < 100_000; i++ {
		for j := 0; j < 4; j++ {
			s.Add(poolEvent(events.EventPoolAcquire, "db", ts))
			ts += 10
		}
		for j := 0; j < 4; j++ {
			s.Add(poolEvent(events.EventPoolRelease, "db", ts))
			ts += 10
		}
	}
	stats := s.PoolStats()
	if stats.PeakConnections != 4 || stats.TotalAcquires != 400_000 || stats.TotalReleases != 400_000 || stats.ReleaseRatio != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.AvgConnections < 1.9 || stats.AvgConnections > 2.1 {
		t.Fatalf("average = %v, want about 2", stats.AvgConnections)
	}
	p := s.Pools[PoolKey{Pool: "db"}]
	if p.Current != 0 || p.Peak != 4 || p.LastAcquireAt == 0 {
		t.Fatalf("pool = %+v", p)
	}
}

func TestPoolReplayMatchesAnalyzePool(t *testing.T) {
	evs := []*events.Event{
		poolEvent(events.EventPoolRelease, "", 5),
		poolEvent(events.EventPoolAcquire, "", 10),
		poolEvent(events.EventPoolAcquire, "", 20),
		poolEvent(events.EventPoolAcquire, "b", 25),
		poolEvent(events.EventPoolRelease, "", 30),
		poolEvent(events.EventPoolRelease, "b", 40),
		poolEvent(events.EventPoolAcquire, "", 50),
	}
	var acquires, releases []*events.Event
	for _, e := range evs {
		if e.Type == events.EventPoolAcquire {
			acquires = append(acquires, e)
		} else {
			releases = append(releases, e)
		}
	}
	want := AnalyzePool(acquires, releases, nil)
	got := SignalTotalsOf(evs).PoolStats()
	if got.TotalAcquires != want.TotalAcquires || got.TotalReleases != want.TotalReleases ||
		got.PeakConnections != want.PeakConnections || got.ReleaseRatio != want.ReleaseRatio ||
		got.AvgConnections != want.AvgConnections {
		t.Fatalf("totals = %+v, AnalyzePool = %+v", got, want)
	}
	if def := SignalTotalsOf(evs).Pools[PoolKey{Pool: "default"}]; def.Current != 2 || def.Peak != 2 {
		t.Fatalf("default pool = %+v", def)
	}
}

func TestAnEventOutOfOrderAddsNoHeldTime(t *testing.T) {
	var s SignalTotals
	s.Add(poolEvent(events.EventPoolAcquire, "p", 100))
	s.Add(poolEvent(events.EventPoolAcquire, "p", 50))
	s.Add(poolEvent(events.EventPoolRelease, "p", 200))
	p := s.Pools[PoolKey{Pool: "p"}]
	if p.FirstAt != 50 || p.LastAt != 200 || p.HeldNS != 200 {
		t.Fatalf("pool = %+v", p)
	}
}

func TestPoolQueuesAndDescriptorsMergeAcrossPods(t *testing.T) {
	var s SignalTotals
	s.Add(onPod(&events.Event{Type: events.EventPoolExhausted, LatencyNS: 4}, "ns", "a"))
	s.Add(onPod(&events.Event{Type: events.EventPoolExhausted, LatencyNS: 9}, "ns", "b"))
	s.Add(onPod(&events.Event{Type: events.EventOpen}, "ns", "a"))
	s.Add(onPod(&events.Event{Type: events.EventOpen, Error: -2}, "ns", "a"))
	s.Add(onPod(&events.Event{Type: events.EventClose}, "ns", "b"))
	if q := s.PoolQueue(); q != (QueueTotal{Count: 2, SumNS: 13, MaxNS: 9}) {
		t.Fatalf("queue = %+v", q)
	}
	if d := s.DescriptorBalance(); d != (DescriptorTotal{Opened: 1, Closed: 1}) {
		t.Fatalf("descriptors = %+v", d)
	}
}

func TestEveryMapIsBounded(t *testing.T) {
	var s SignalTotals
	for i := 0; i < maxSignalKeys+50; i++ {
		pod := fmt.Sprintf("p%d", i)
		s.Add(onPod(copyFailBind(1), "ns", pod))
		s.Add(onPod(&events.Event{Type: events.EventResourceLimit, Error: 1}, "ns", pod))
		s.Add(onPod(poolEvent(events.EventPoolAcquire, pod, 1), "ns", "one"))
		s.Add(onPod(&events.Event{Type: events.EventPoolExhausted}, "ns", pod))
		s.Add(onPod(&events.Event{Type: events.EventClose}, "ns", pod))
	}
	if len(s.CopyFail) != maxSignalKeys+1 || len(s.Resources) != maxSignalKeys+1 || len(s.Pools) != maxSignalKeys+1 ||
		len(s.PoolQueues) != maxSignalKeys+1 || len(s.Descriptors) != maxSignalKeys+1 {
		t.Fatalf("sizes = %d %d %d %d %d", len(s.CopyFail), len(s.Resources), len(s.Pools), len(s.PoolQueues), len(s.Descriptors))
	}
	if s.CopyFail[OtherPods].Count != 50 || s.Pools[PoolKey{Pod: OtherPods, Pool: OtherPools}].Acquires != 50 {
		t.Fatalf("overflow = %+v %+v", s.CopyFail[OtherPods], s.Pools[PoolKey{Pod: OtherPods, Pool: OtherPools}])
	}
	if s.Resources[ResourceKey{Pod: OtherPods}].Count != 50 || s.PoolQueues[OtherPods].Count != 50 || s.Descriptors[OtherPods].Closed != 50 {
		t.Fatal("overflow not counted under OtherPods")
	}
}

func TestForPodKeepsOnlyThatPod(t *testing.T) {
	var s SignalTotals
	for _, pod := range []string{"a", "b"} {
		s.Add(onPod(copyFailBind(1), "ns", pod))
		s.Add(onPod(&events.Event{Type: events.EventResourceLimit, Error: 70}, "ns", pod))
		s.Add(onPod(poolEvent(events.EventPoolAcquire, "db", 1), "ns", pod))
		s.Add(onPod(&events.Event{Type: events.EventPoolExhausted}, "ns", pod))
		s.Add(onPod(&events.Event{Type: events.EventClose}, "ns", pod))
	}
	a := PodRef{Namespace: "ns", Pod: "a"}
	got := s.ForPod(a)
	if len(got.CopyFail) != 1 || len(got.Resources) != 1 || len(got.Pools) != 1 || len(got.PoolQueues) != 1 || len(got.Descriptors) != 1 {
		t.Fatalf("ForPod = %+v", got)
	}
	for _, p := range got.Pods() {
		if p != a {
			t.Fatalf("ForPod holds %+v", p)
		}
	}
	if !s.ForPod(PodRef{Pod: "missing"}).Empty() {
		t.Fatal("a pod with no signals is not empty")
	}
	if n := len(s.Pods()); n != 2 {
		t.Fatalf("Pods = %d, want 2", n)
	}
}

func TestPodsListsEveryKindOfSignal(t *testing.T) {
	cases := map[string]*events.Event{
		"copy fail":   copyFailBind(1),
		"resource":    {Type: events.EventResourceLimit},
		"pool":        {Type: events.EventPoolRelease},
		"queue":       {Type: events.EventPoolExhausted},
		"descriptors": {Type: events.EventClose},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			s := SignalTotalsOf([]*events.Event{onPod(e, "ns", name)})
			if s.Empty() {
				t.Fatal("empty")
			}
			if pods := s.Pods(); len(pods) != 1 || pods[0].Pod != name {
				t.Fatalf("Pods = %+v", pods)
			}
		})
	}
}

func TestCloneIsIndependent(t *testing.T) {
	s := SignalTotalsOf([]*events.Event{copyFailBind(1)})
	c := s.Clone()
	s.Add(copyFailBind(1))
	if c.CopyFail[PodRef{}].Count != 1 {
		t.Fatal("clone changed with the original")
	}
	if !(SignalTotals{}).Clone().Empty() {
		t.Fatal("clone of nothing is not empty")
	}
}

type keepsSignals struct{ s SignalTotals }

func (k keepsSignals) SignalTotals() SignalTotals { return k.s }

func TestSignalsOfPrefersTheDiagnosticiansOwnTotals(t *testing.T) {
	own := SignalTotalsOf([]*events.Event{copyFailBind(1), copyFailBind(1)})
	got := SignalsOf(keepsSignals{own}, func() []*events.Event {
		t.Fatal("events read when totals were kept")
		return nil
	})
	if got.CopyFail[PodRef{}].Count != 2 {
		t.Fatalf("got %+v", got)
	}
	fromEvents := SignalsOf(struct{}{}, func() []*events.Event { return []*events.Event{copyFailBind(1)} })
	if fromEvents.CopyFail[PodRef{}].Count != 1 {
		t.Fatalf("from events = %+v", fromEvents)
	}
}

func TestPoolStatsOfNothing(t *testing.T) {
	if got := (SignalTotals{}).PoolStats(); got != (PoolStats{}) {
		t.Fatalf("PoolStats = %+v", got)
	}
}
