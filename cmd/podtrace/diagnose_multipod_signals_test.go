package main

import (
	"context"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose"
	"github.com/gma1k/podtrace/internal/diagnose/analyzer"
	"github.com/gma1k/podtrace/internal/events"
)

func copyFailBindFor(pod string) *events.Event {
	return &events.Event{Type: events.EventAFALG, Target: "aead", Bytes: 1000, ProcessName: "exploit",
		K8s: &events.K8sMetadata{Namespace: "ns", PodName: pod}}
}

func TestAPodWhoseEventsWereAllSampledOutStillGetsABucket(t *testing.T) {
	signals := analyzer.SignalTotalsOf([]*events.Event{
		copyFailBindFor("quiet"),
		copyFailBindFor("loud"),
		{Type: events.EventClose, K8s: &events.K8sMetadata{PodName: analyzer.OtherPods.Pod}},
	})
	kept := []*events.Event{writeForPod("loud", 1)}
	buckets, order := podBuckets(kept, nil, signals)
	if len(order) != 2 || order[0] != "ns/loud" || order[1] != "ns/quiet" {
		t.Fatalf("order = %v", order)
	}
	if b := buckets["ns/quiet"]; b == nil || len(b.events) != 0 || b.podName != "quiet" || b.namespace != "ns" {
		t.Fatalf("quiet bucket = %+v", b)
	}
	if len(buckets["ns/loud"].events) != 1 || len(buckets["ns/loud"].contexts) != 1 {
		t.Fatalf("loud bucket = %+v", buckets["ns/loud"])
	}
	if _, ok := buckets["/"+analyzer.OtherPods.Pod]; ok {
		t.Fatal("the overflow key got a bucket of its own")
	}
}

func TestEachPodSectionReportsItsOwnCopyFailBindsOnce(t *testing.T) {
	d := diagnose.NewDiagnosticianWithThresholds(errorRateThreshold, rttSpikeThreshold, fsSlowThreshold)
	d.AddEvent(copyFailBindFor("pod-a"))
	d.AddEvent(copyFailBindFor("pod-a"))
	d.AddEvent(writeForPod("pod-b", 22))
	d.Finish()

	got := diagnosisByPod(context.Background(), d)
	a := strings.Index(got, "Diagnosis: ns/pod-a")
	b := strings.Index(got, "Diagnosis: ns/pod-b")
	if a < 0 || b < a {
		t.Fatalf("report has no per-pod sections:\n%s", got)
	}
	if !strings.Contains(got[a:b], "- pod-a (exploit, uid 1000; 2 binds)") {
		t.Errorf("pod-a section does not report its 2 binds once:\n%s", got[a:b])
	}
	if strings.Contains(got[b:], "Copy-Fail") {
		t.Errorf("pod-b section reports pod-a's binds:\n%s", got[b:])
	}
}
