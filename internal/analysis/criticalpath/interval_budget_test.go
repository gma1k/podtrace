package criticalpath

import (
	"runtime"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func fill(c *Collector, id uint64, waits uint64) {
	for i := range waits {
		c.Feed(wait(id, events.EventTCPRecv, 2*i, 2*i+1))
	}
}

func roomHeld(c *Collector) int {
	n := 0
	for _, p := range c.open {
		n += cap(p.intervals)
	}
	return n
}

func TestRequestsThatNeverFinishStayWithinTheWaitBudget(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c := New()
	for id := uint64(1); id <= maxOpenRequests; id++ {
		fill(c, id, maxIntervals)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	if c.held > maxHeldIntervals || c.held != roomHeld(c) {
		t.Errorf("accounted room for %d waits, requests hold %d, bound %d", c.held, roomHeld(c), maxHeldIntervals)
	}
	if held := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 20; held > 40 {
		t.Errorf("the collector holds %d MiB", held)
	}
	if _, ok := c.open[requestKey{correlationID: maxOpenRequests}]; !ok || c.Summary().Evicted == 0 {
		t.Error("the newest request was dropped, or none was")
	}
	runtime.KeepAlive(c)
}

func TestTheRequestBeingFedIsNotDroppedToMakeRoomForItself(t *testing.T) {
	for name, stale := range map[string]bool{"oldest": false, "behind one already finished": true} {
		c := New()
		if stale {
			c.Feed(wait(1<<50, events.EventTCPRecv, 0, 1))
			c.Feed(finished(1<<50, 0, 2, 0))
		}
		fill(c, 1, firstIntervals)
		for id := uint64(2); c.held <= maxHeldIntervals-maxIntervals; id++ {
			fill(c, id, maxIntervals)
		}
		for ; c.held < maxHeldIntervals; fill(c, 1<<51+uint64(c.held), 1) {
		}
		c.Feed(wait(1, events.EventTCPRecv, 5000, 5001))
		p, ok := c.open[requestKey{correlationID: 1}]
		if !ok || len(p.intervals) != firstIntervals+1 {
			t.Errorf("%s: the request being fed was dropped", name)
		}
		if c.held != roomHeld(c) || c.held > maxHeldIntervals || c.Summary().Evicted != 1 {
			t.Errorf("%s: accounted %d, held %d, evicted %d", name, c.held, roomHeld(c), c.Summary().Evicted)
		}
	}
}

func TestAFinishedRequestGivesItsRoomBack(t *testing.T) {
	c := New()
	fill(c, 1, 100)
	if c.held == 0 {
		t.Fatal("no room accounted")
	}
	c.Feed(finished(1, 0, 300, 0))
	if c.held != 0 {
		t.Errorf("room for %d waits still accounted", c.held)
	}
}

func TestWaitsThatOverlapOrTouchAreKeptAsOne(t *testing.T) {
	c := New()
	key := requestKey{correlationID: 1}
	c.Feed(wait(1, events.EventTCPRecv, 10, 20))
	c.Feed(wait(1, events.EventTCPSend, 20, 30))
	c.Feed(wait(1, events.EventTCPRecv, 5, 25))
	if got := c.open[key].intervals; len(got) != 1 || got[0].start != 5*ms || got[0].end != 30*ms {
		t.Fatalf("waits = %+v, want one from 5 to 30ms", got)
	}
	c.Feed(wait(1, events.EventRead, 25, 32))
	c.Feed(wait(1, events.EventRead, 40, 45))
	c.Feed(wait(1, events.EventRead, 1, 2))
	if got := len(c.open[key].intervals); got != 4 {
		t.Fatalf("kept %d waits, want those of another category or apart in time on their own", got)
	}
	c.Feed(finished(1, 0, 50, 0))
	r := only(t, c)
	if shareOf(r, Network) != 25*time.Millisecond || shareOf(r, Filesystem) != 8*time.Millisecond {
		t.Errorf("shares = %+v", r.Shares)
	}
}

func TestTwoContainersStartingARequestTogetherAreToldApart(t *testing.T) {
	c := New()
	for cgroup, typ := range map[uint64]events.EventType{7: events.EventTCPRecv, 8: events.EventRead} {
		e := wait(5, typ, 0, 10*cgroup)
		e.CgroupID = cgroup
		c.Feed(e)
	}
	for _, cgroup := range []uint64{7, 8} {
		done := finished(5, 0, 100+cgroup, 0)
		done.CgroupID = cgroup
		c.Feed(done)
	}
	s := c.Summary()
	if s.Requests != 2 || s.Late != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if shareOf(s.Slowest[1], Network) != 70*time.Millisecond || shareOf(s.Slowest[1], Filesystem) != 0 ||
		shareOf(s.Slowest[0], Filesystem) != 80*time.Millisecond || shareOf(s.Slowest[0], Network) != 0 {
		t.Errorf("slowest = %+v; each request must keep only its own container's waits", s.Slowest)
	}
}
