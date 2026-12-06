package report

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
	"github.com/gma1k/podtrace/internal/events"
)

type totalsMock struct {
	secMock
	totals analyzer.SignalTotals
}

func (m *totalsMock) SignalTotals() analyzer.SignalTotals { return m.totals }

func withTotals(evs ...*events.Event) *totalsMock {
	return &totalsMock{totals: analyzer.SignalTotalsOf(evs)}
}

func onPod(e *events.Event, namespace, pod string) *events.Event {
	e.K8s = &events.K8sMetadata{Namespace: namespace, PodName: pod}
	return e
}

func bind(process string, uid uint64) *events.Event {
	return &events.Event{Type: events.EventAFALG, Target: "aead", Bytes: uid, ProcessName: process}
}

func TestTheSecuritySectionReadsTheTotalsNotTheBuffer(t *testing.T) {
	m := withTotals(onPod(bind("exploit", 1000), "ns", "victim"), onPod(bind("exploit", 1000), "ns", "victim"))
	s := GenerateSecuritySection(m)
	if !strings.Contains(s, "    - victim (exploit, uid 1000; 2 binds)\n") {
		t.Fatalf("section:\n%s", s)
	}
}

func TestTheSecuritySectionMergesAPodNameAcrossNamespacesTheSameWayEveryRun(t *testing.T) {
	m := withTotals(onPod(bind("aaa", 1), "ns1", "web"), onPod(bind("zzz", 2), "ns2", "web"), bind("\x1b[31mred", 3))
	for run := 0; run < 30; run++ {
		s := GenerateSecuritySection(m)
		if !strings.Contains(s, "    - web (zzz, uid 2; 2 binds)\n") || !strings.Contains(s, "    - (unknown pod) (") || strings.Contains(s, "\x1b") {
			t.Fatalf("section:\n%q", s)
		}
	}
}

func TestTheResourceSectionReadsTheTotals(t *testing.T) {
	m := withTotals(
		&events.Event{Type: events.EventResourceLimit, TCPState: 0, Error: 50},
		&events.Event{Type: events.EventResourceLimit, TCPState: 9, Error: 91, Bytes: 2048},
	)
	s := GenerateResourceSection(m)
	for _, want := range []string{"  CPU:\n", "    Average utilization: 50.0%\n", "  Resource-9:\n", "    Current usage: 2.00 KB\n", "      - CRITICAL: 1\n", "Status: CRITICAL"} {
		if !strings.Contains(s, want) {
			t.Errorf("section lacks %q:\n%s", want, s)
		}
	}
	if GenerateResourceSection(&totalsMock{}) != "" {
		t.Error("no resource totals rendered a section")
	}
}

func TestThePoolSectionReadsTheTotals(t *testing.T) {
	var evs []*events.Event
	for i := uint64(0); i < 4; i++ {
		evs = append(evs, &events.Event{Type: events.EventPoolAcquire, Target: "db", Timestamp: 1_000_000_000 + i})
	}
	evs = append(evs, &events.Event{Type: events.EventPoolRelease, Target: "db", Timestamp: 1_000_000_010})
	m := withTotals(evs...)
	s := GeneratePoolSection(m, 0)
	for _, want := range []string{"Total acquires: 4", "Total releases: 1", "Peak connections: 4\n", "Current connections: 3 (peak: 4)", "Last acquire: "} {
		if !strings.Contains(s, want) {
			t.Errorf("section lacks %q:\n%s", want, s)
		}
	}
	if GeneratePoolSection(&totalsMock{}, 0) != "" {
		t.Error("no pool totals rendered a section")
	}
}

func TestPoolsAreListedBusiestFirstThenByName(t *testing.T) {
	m := withTotals(
		&events.Event{Type: events.EventPoolAcquire, Target: "b"},
		&events.Event{Type: events.EventPoolAcquire, Target: "a"},
		&events.Event{Type: events.EventPoolAcquire, Target: "c"},
		&events.Event{Type: events.EventPoolAcquire, Target: "c"},
	)
	got := poolSummariesOf(m.totals)
	if len(got) != 3 || got[0].PoolID != "c" || got[1].PoolID != "a" || got[2].PoolID != "b" {
		t.Fatalf("order = %+v", got)
	}
	if !got[0].LastAcquire.IsZero() {
		t.Fatal("a pool with no acquire time shows one")
	}
	if r := poolSummariesOf(withTotals(&events.Event{Type: events.EventPoolRelease, Target: "r"}).totals); r[0].ReleaseRatio != 0 {
		t.Fatalf("a pool with no acquires has release ratio %v", r[0].ReleaseRatio)
	}
}

func TestQueuedAcquisitionsAloneOpenThePoolSection(t *testing.T) {
	m := withTotals(&events.Event{Type: events.EventPoolExhausted, LatencyNS: 2_000_000}, &events.Event{Type: events.EventPoolExhausted, LatencyNS: 4_000_000})
	s := GeneratePoolSection(m, 0)
	if !strings.Contains(s, "Queued on an exhausted pool: 2") || !strings.Contains(s, "Queue wait: avg 3.00ms, max 4.00ms") || strings.Contains(s, "Total acquires") {
		t.Fatalf("section:\n%s", s)
	}
}

func TestTheDescriptorLineReadsTheTotals(t *testing.T) {
	m := withTotals(&events.Event{Type: events.EventOpen}, &events.Event{Type: events.EventOpen}, &events.Event{Type: events.EventOpen})
	m.evs = []*events.Event{{Type: events.EventOpen}, {Type: events.EventClose}, {Type: events.EventClose}}
	if s := GenerateSyscallSection(m, 0); !strings.Contains(s, "Potential descriptor leak: 3 more opens than closes") {
		t.Fatalf("section:\n%s", s)
	}
}

func TestIssuesTakeTheResourcePeakFromTheTotals(t *testing.T) {
	m := withTotals(&events.Event{Type: events.EventResourceLimit, TCPState: 1, Error: 96})
	if s := GenerateIssuesSection(m); !strings.Contains(s, "Memory - 96% utilization") {
		t.Fatalf("issues:\n%s", s)
	}
	trigger := GenerateTriggerSection(Trigger{IssueID: string(detector.IDResourceSaturation)}, m)
	if !strings.Contains(trigger, "detected it too") {
		t.Fatalf("trigger:\n%s", trigger)
	}
}

type sampledTotalsMock struct {
	totalsMock
	seen, out int
}

func (m *sampledTotalsMock) EventsSeen() int       { return m.seen }
func (m *sampledTotalsMock) EventsSampledOut() int { return m.out }

type sessionShareMock struct{ totalsMock }

func (m *sessionShareMock) SessionSampling() (int, int, bool) { return 100, 40, true }

func TestTheSamplingNoticeNamesTheExactFigures(t *testing.T) {
	for name, d := range map[string]Diagnostician{
		"own buffer":    &sampledTotalsMock{seen: 100, out: 40},
		"session share": &sessionShareMock{},
	} {
		if got := samplingNotice(d); !strings.HasSuffix(got, exactCountsNote) {
			t.Errorf("%s: notice = %q", name, got)
		}
	}
	if got := samplingNotice(&sampledTotalsMock{seen: 100}); got != "" {
		t.Errorf("a buffer that never sampled has notice %q", got)
	}
}
