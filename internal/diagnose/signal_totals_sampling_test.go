package diagnose

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
	"github.com/gma1k/podtrace/internal/events"
)

func onPod(e *events.Event, pod string) *events.Event {
	e.K8s = &events.K8sMetadata{Namespace: "tenant", PodName: pod}
	return e
}

func sampledDiagnostician(capacity int) *Diagnostician {
	d := NewDiagnosticianWithThresholds(10, 100, 10)
	d.maxEvents = capacity
	d.sampleUniform = rising()
	d.SetTimeWindow(time.Unix(0, 0), time.Unix(60, 0))
	return d
}

func flood(d *Diagnostician, n int) {
	for i := 0; i < n; i++ {
		d.AddEvent(onPod(&events.Event{Type: events.EventTCPSend, Timestamp: uint64(i)}, "loud"))
	}
}

func buffered(d *Diagnostician, typ events.EventType) int {
	n := 0
	for _, e := range d.GetEvents() {
		if e.Type == typ {
			n++
		}
	}
	return n
}

func TestACopyFailBindSampledOutOfTheBufferIsStillReported(t *testing.T) {
	d := sampledDiagnostician(500)
	flood(d, 50_000)
	d.AddEvent(onPod(&events.Event{Type: events.EventAFALG, Target: "aead", Bytes: 1000, ProcessName: "exploit"}, "loud"))
	if buffered(d, events.EventAFALG) != 0 {
		t.Fatal("the bind was kept; the test needs it sampled out")
	}
	report := d.GenerateReport()
	if !strings.Contains(report, "Copy-Fail (CVE-2026-31431)") || !strings.Contains(report, "- loud (exploit, uid 1000)") {
		t.Fatalf("report lacks the Copy-Fail finding:\n%s", report)
	}
	if !strings.Contains(report, "Security findings, resource limits, connection pool occupancy and the descriptor balance count every event") {
		t.Fatalf("sampling notice does not say which figures are exact:\n%s", report)
	}
}

func TestAResourcePeakSampledOutStillRaisesSaturation(t *testing.T) {
	d := sampledDiagnostician(500)
	for i := 0; i < 1000; i++ {
		d.AddEvent(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 1, Error: 40, Timestamp: uint64(i)}, "loud"))
	}
	flood(d, 50_000)
	d.AddEvent(onPod(&events.Event{Type: events.EventResourceLimit, TCPState: 1, Error: 97, Bytes: 1 << 30, Timestamp: 1 << 40}, "loud"))
	for _, e := range d.GetEvents() {
		if e.Type == events.EventResourceLimit && e.Error == 97 {
			t.Fatal("the peak was kept; the test needs it sampled out")
		}
	}
	report := d.GenerateReport()
	for _, want := range []string{"Events: 1001\n", "Max utilization: 97%\n", "Current usage: 1.00 GB\n", "EMERGENCY: 1\n", "Resource limit EMERGENCY: Memory - 97% utilization"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestPoolOccupancyStaysExactWhileTheBufferSamples(t *testing.T) {
	d := sampledDiagnostician(2_000)
	d.sampleUniform = nil
	ts := uint64(1)
	for cycle := 0; cycle < 50_000; cycle++ {
		for _, typ := range []events.EventType{events.EventPoolAcquire, events.EventPoolAcquire, events.EventPoolAcquire, events.EventPoolAcquire,
			events.EventPoolRelease, events.EventPoolRelease, events.EventPoolRelease, events.EventPoolRelease,
			events.EventOpen, events.EventClose} {
			d.AddEvent(onPod(&events.Event{Type: typ, Target: "orders-db", Timestamp: ts}, "app"))
			ts += 100
		}
	}
	if d.EventsSampledOut() == 0 {
		t.Fatal("the buffer did not sample")
	}
	report := d.GenerateReport()
	for _, want := range []string{
		"Total acquires: 200000", "Total releases: 200000", "Peak connections: 4\n",
		"Current connections: 0 (peak: 4)", "Acquires: 200000, Releases: 200000",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	m := regexp.MustCompile(`Average connections in use: ([0-9.]+)`).FindStringSubmatch(report)
	if m == nil {
		t.Fatalf("no average:\n%s", report)
	}
	if avg, _ := strconv.ParseFloat(m[1], 64); avg < 1.5 || avg > 2.5 {
		t.Errorf("average = %v, want about 2", avg)
	}
	if strings.Contains(report, "Potential descriptor leak") {
		t.Error("a balanced workload reported a descriptor leak")
	}
}

func TestAQueuedAcquisitionSampledOutIsStillCounted(t *testing.T) {
	d := sampledDiagnostician(500)
	flood(d, 50_000)
	d.AddEvent(onPod(&events.Event{Type: events.EventPoolExhausted, LatencyNS: 3_000_000}, "loud"))
	report := d.GenerateReport()
	if !strings.Contains(report, "Queued on an exhausted pool: 1") || !strings.Contains(report, "Queue wait: avg 3.00ms, max 3.00ms") {
		t.Fatalf("report lacks the queued acquisition:\n%s", report)
	}
}

func TestAChildGivenSignalTotalsReportsThemWithoutCountingItsEvents(t *testing.T) {
	session := NewDiagnostician()
	bind := onPod(&events.Event{Type: events.EventAFALG, Target: "aead", Bytes: 7, ProcessName: "x"}, "quiet")
	session.AddEvent(bind)
	child := NewDiagnostician()
	child.InheritSignalTotals(session.SignalTotals().ForPod(analyzer.PodRef{Namespace: "tenant", Pod: "quiet"}))
	child.AddEvent(bind)
	if got := child.SignalTotals().CopyFail[analyzer.PodRef{Namespace: "tenant", Pod: "quiet"}].Count; got != 1 {
		t.Fatalf("child counted %d binds, want the inherited 1", got)
	}
	empty := NewDiagnostician()
	empty.InheritSignalTotals(session.SignalTotals())
	if report := empty.GenerateReport(); !strings.Contains(report, "Copy-Fail") {
		t.Fatalf("a child with signals but no buffered events reported nothing:\n%s", report)
	}
	if report := NewDiagnostician().GenerateReport(); report != "No events collected during the diagnostic period.\n" {
		t.Fatalf("an empty diagnostician reported:\n%s", report)
	}
}

func TestSignalTotalsIsASnapshot(t *testing.T) {
	d := NewDiagnostician()
	d.AddEvent(&events.Event{Type: events.EventClose})
	snap := d.SignalTotals()
	d.AddEvent(&events.Event{Type: events.EventClose})
	if snap.DescriptorBalance().Closed != 1 || d.SignalTotals().DescriptorBalance().Closed != 2 {
		t.Fatal("the snapshot changed with the diagnostician")
	}
}

func TestTheRareSignalTypesSampleAtRateOne(t *testing.T) {
	for _, typ := range []events.EventType{events.EventAFALG, events.EventResourceLimit} {
		if got := samplingRate(typ); got != 1 {
			t.Errorf("%v rate = %d, want 1", typ, got)
		}
	}
	if samplingRate(events.EventDNSQuery) != samplingRate(events.EventDNS) {
		t.Error("DNS queries and responses sample at different rates, so lookups count the larger of two samples")
	}
}
