package tracker

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func peer(service string) map[string]interface{} {
	return map[string]interface{}{"target_service": service, "target_namespace": "default"}
}

func TestSendsAndReceivesAreNotCountedAsConnections(t *testing.T) {
	pct := NewPodCommunicationTracker("src", "default")
	pct.ProcessEvent(&events.Event{Type: events.EventConnect, LatencyNS: uint64(4 * time.Millisecond)}, peer("db"))
	for i := 0; i < 10_000; i++ {
		typ := events.EventTCPSend
		if i%2 == 1 {
			typ = events.EventTCPRecv
		}
		pct.ProcessEvent(&events.Event{Type: typ, Bytes: 10, LatencyNS: uint64(time.Millisecond)}, peer("db"))
	}
	pct.ProcessEvent(&events.Event{Type: events.EventUDPSend, Bytes: 5}, peer("db"))
	s := pct.GetSummary()
	if len(s) != 1 {
		t.Fatalf("summaries = %+v", s)
	}
	got := s[0]
	if got.ConnectionCount != 1 || got.OperationCount != 10_001 || got.TotalBytes != 100_005 {
		t.Fatalf("summary = %+v", got)
	}
	if got.AvgConnectLatency != 4*time.Millisecond {
		t.Fatalf("connect latency = %v, want the connect's own", got.AvgConnectLatency)
	}
	if got.AvgOperationLatency < 999*time.Microsecond || got.AvgOperationLatency > time.Millisecond {
		t.Fatalf("operation latency = %v", got.AvgOperationLatency)
	}
	report := GeneratePodCommunicationReport(s)
	for _, want := range []string{"Connections: 1\n", "Send/receive operations: 10001\n", "Avg connect latency: 4.00ms\n", "Avg send/receive latency: 1.00ms\n"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

func TestAPeerReachedOnlyOverUDPShowsNoConnections(t *testing.T) {
	pct := NewPodCommunicationTracker("src", "default")
	pct.ProcessEvent(&events.Event{Type: events.EventUDPSend}, peer("dns"))
	report := GeneratePodCommunicationReport(pct.GetSummary())
	if !strings.Contains(report, "Connections: 0\n") || !strings.Contains(report, "Send/receive operations: 1\n") {
		t.Fatalf("report:\n%s", report)
	}
	if strings.Contains(report, "latency") {
		t.Fatalf("report shows a latency nothing measured:\n%s", report)
	}
}

func TestPeersAreRankedByActivityThenNameThenNamespace(t *testing.T) {
	pct := NewPodCommunicationTracker("src", "default")
	pct.ProcessEvent(&events.Event{Type: events.EventConnect}, peer("quiet"))
	for i := 0; i < 3; i++ {
		pct.ProcessEvent(&events.Event{Type: events.EventTCPSend}, peer("busy"))
	}
	pct.ProcessEvent(&events.Event{Type: events.EventConnect}, map[string]interface{}{"target_service": "quiet", "target_namespace": "a"})
	s := pct.GetSummary()
	if len(s) != 3 || s[0].Target != "busy" || s[1].Namespace != "a" || s[2].Namespace != "default" {
		t.Fatalf("order = %+v", s)
	}
}

func TestARefusedNonBlockingConnectIsAnErrorToItsPeer(t *testing.T) {
	pct := NewPodCommunicationTracker("src", "default")
	for i := 0; i < 3; i++ {
		pct.ProcessEvent(&events.Event{Type: events.EventConnect, LatencyNS: uint64(time.Millisecond)}, peer("multi"))
		pct.ProcessEvent(&events.Event{Type: events.EventConnectResult, Error: -111}, peer("multi"))
	}
	pct.ProcessEvent(&events.Event{Type: events.EventConnect}, peer("multi"))
	pct.ProcessEvent(&events.Event{Type: events.EventConnectResult}, peer("multi"))

	s := pct.GetSummary()
	if len(s) != 1 || s[0].ConnectionCount != 4 || s[0].ErrorCount != 3 || s[0].OperationCount != 0 {
		t.Fatalf("summary = %+v, want 4 connections, 3 refused, no operations", s)
	}
	if s[0].AvgConnectLatency != 750*time.Microsecond {
		t.Fatalf("connect latency = %v, want the connects' own", s[0].AvgConnectLatency)
	}
	if !strings.Contains(GeneratePodCommunicationReport(s), "Errors: 3") {
		t.Fatalf("report does not show the refused connects:\n%s", GeneratePodCommunicationReport(s))
	}
}
