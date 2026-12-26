package diagnose

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/report"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
)

func withMemoryLimit(t *testing.T, limit int64, ok bool) {
	t.Helper()
	orig := containerMemoryLimit
	containerMemoryLimit = func() (int64, bool) { return limit, ok }
	t.Cleanup(func() { containerMemoryLimit = orig })
}

func TestTheBufferTakesAQuarterOfTheMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		limit int64
		ok    bool
		want  int64
	}{
		{1 << 30, true, 256 << 20},
		{512 << 20, true, 128 << 20},
		{1 << 20, true, minimumBufferBytes},
		{0, false, 0},
	} {
		withMemoryLimit(t, tc.limit, tc.ok)
		for name, d := range map[string]*Diagnostician{
			"plain":            NewDiagnostician(),
			"thresholds":       NewDiagnosticianWithThresholds(10, 100, 10),
			"k8s + thresholds": NewDiagnosticianWithK8sAndThresholds("p", "n", 10, 100, 10),
		} {
			if d.maxBytes != tc.want || d.maxEvents != config.MaxEvents {
				t.Errorf("%s under %d MiB: %d bytes and %d events, want %d and %d", name, tc.limit>>20, d.maxBytes, d.maxEvents, tc.want, config.MaxEvents)
			}
		}
	}
}

func stackBearingEvent(i int) *events.Event {
	return &events.Event{
		Type: events.EventTCPRecv, PID: 1234, CgroupID: 77, LatencyNS: 5_000_000, Timestamp: uint64(i),
		ProcessName: strings.Repeat("p", 15), Stack: make([]uint64, config.MaxStackDepth),
		Target: strings.Repeat("t", 127), Details: strings.Repeat("d", 127),
		PeerSrcIP: strings.Repeat("1", 13), PeerDstIP: strings.Repeat("2", 13),
	}
}

func liveHeap() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return safeconv.Uint64ToInt64(m.HeapAlloc)
}

func TestEventsWithDeepStacksStayWithinTheMemoryShare(t *testing.T) {
	const limit = 128 << 20
	withMemoryLimit(t, limit, true)
	before := liveHeap()
	d := NewDiagnostician()
	d.errorCorrelator = nil
	for i := range 120_000 {
		d.AddEvent(stackBearingEvent(i))
	}
	held := liveHeap() - before
	if share := int64(limit * bufferShareOfMemory); held > share {
		t.Errorf("the buffer holds %d MiB, want at most its %d MiB share", held>>20, share>>20)
	}
	if d.EventsSampledOut() == 0 || len(d.GetEvents()) < 10_000 {
		t.Errorf("kept %d and sampled out %d events", len(d.GetEvents()), d.EventsSampledOut())
	}
	var sum int64
	for _, e := range d.GetEvents() {
		sum += bufferedEventBytes(e)
	}
	if sum != d.heldBytes || len(d.costs) != len(d.events) {
		t.Errorf("accounted %d bytes for %d costs, the buffer holds %d for %d events", d.heldBytes, len(d.costs), sum, len(d.events))
	}
	runtime.KeepAlive(d)
}

func TestTheEstimatedCostOfABufferedEventCoversWhatItRetains(t *testing.T) {
	withMemoryLimit(t, 0, false)
	small := func(i int) *events.Event {
		return &events.Event{Type: events.EventTCPRecv, PID: 1234, Error: -11, LatencyNS: 10_000, Timestamp: uint64(i),
			ProcessName: strings.Repeat("p", 7), Target: strings.Repeat("t", 15)}
	}
	for name, make := range map[string]func(int) *events.Event{"small": small, "deep stack": stackBearingEvent} {
		const n = 100_000
		before := liveHeap()
		d := NewDiagnostician()
		d.errorCorrelator = nil
		for i := range n {
			d.AddEvent(make(i))
		}
		perEvent := (liveHeap() - before) / n
		if estimate := bufferedEventBytes(make(0)); perEvent > estimate || perEvent < estimate/2 {
			t.Errorf("%s: an event retained %d bytes, estimated %d", name, perEvent, estimate)
		}
		runtime.KeepAlive(d)
	}
}

func TestAnEventLargerThanTheWholeBoundIsStillKept(t *testing.T) {
	d := NewDiagnostician()
	d.maxBytes = 1
	d.sampleUniform = falling()
	d.AddEvent(stackBearingEvent(1))
	d.AddEvent(stackBearingEvent(2))
	if got := d.GetEvents(); len(got) != 1 || got[0].Timestamp != 2 {
		t.Errorf("kept %d events, want the one of lowest priority", len(got))
	}
}

func TestTheReportSaysWhenMemoryBoundTheBuffer(t *testing.T) {
	withMemoryLimit(t, 4<<20, true)
	session := NewDiagnostician()
	for i := range 20_000 {
		session.AddEvent(stackBearingEvent(i))
	}
	child := NewDiagnostician()
	child.InheritSessionSampling(session)
	want := fmt.Sprintf("The buffer was kept to 8 MiB of events rather than %d events", config.MaxEvents)
	for name, d := range map[string]*Diagnostician{"session": session, "pod": child} {
		if got := report.GenerateSummarySection(d, time.Second); !strings.Contains(got, want) {
			t.Errorf("%s summary = %q, want %q", name, got, want)
		}
	}

	withMemoryLimit(t, 0, false)
	counted := NewDiagnostician()
	counted.maxEvents = 4
	for i := range 20 {
		counted.AddEvent(stackBearingEvent(i))
	}
	if got := report.GenerateSummarySection(counted, time.Second); counted.EventsSampledOut() == 0 || strings.Contains(got, "MiB") {
		t.Errorf("summary = %q blames memory for a buffer that filled by count", got)
	}
}
