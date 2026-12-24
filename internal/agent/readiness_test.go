package agent

import (
	"context"
	"testing"

	"github.com/go-logr/logr"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestTheRouterSignalsItsFirstPublishOnce(t *testing.T) {
	r := NewRouter(nil)
	before := r.PublishedSignal()
	if closed(before) {
		t.Fatal("the published signal is closed before any rule set was published")
	}
	r.Publish(nil)
	r.Publish(nil)
	if !closed(before) {
		t.Fatal("a signal taken before the first publish stayed open after it")
	}
	if !closed(r.PublishedSignal()) {
		t.Fatal("a signal taken after the first publish is open")
	}
}

func TestARouterPublishedBeforeAnyoneAskedHandsOutAClosedSignal(t *testing.T) {
	r := NewRouter(nil)
	r.Publish([]CRRule{{Key: CRKey{Namespace: "ns", Name: "pt"}}})
	if !closed(r.PublishedSignal()) {
		t.Fatal("the signal of an already published router is open")
	}
}

func TestTheReadinessObserverClosesOnTheFirstAppliedTargetSetAndStillCounts(t *testing.T) {
	m := NewMetrics()
	o := newReadinessEngineObserver(m.EngineObserver())
	if closed(o.applied) {
		t.Fatal("applied is closed before the engine applied anything")
	}
	o.OnTargetsApplied()
	o.OnTargetsApplied()
	if !closed(o.applied) {
		t.Fatal("applied stayed open after the engine applied a target set")
	}
	o.OnCgroupsAttached(3)
	if got := testutil.ToFloat64(m.CgroupsAttached); got != 3 {
		t.Fatalf("cgroups attached = %v, want the metrics observer still counting", got)
	}
}

func TestAwaitRoutingNeedsBothSignals(t *testing.T) {
	published, applied := make(chan struct{}), make(chan struct{})
	close(published)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if awaitRouting(ctx, published, applied) {
		t.Fatal("routing reported ready with the target set never applied")
	}
	close(applied)
	if !awaitRouting(context.Background(), published, applied) {
		t.Fatal("routing not ready with both signals closed")
	}
	if awaitRouting(ctx, make(chan struct{}), applied) {
		t.Fatal("routing reported ready with no rule set published")
	}
}

func TestTheControllerAsksForOneRebuildAtStartup(t *testing.T) {
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer queue.ShutDown()
	if err := enqueueStartupRebuild(context.Background(), queue); err != nil {
		t.Fatal(err)
	}
	if queue.Len() != 1 {
		t.Fatalf("queue holds %d requests, want the one rebuild", queue.Len())
	}
	if got, _ := queue.Get(); got != rebuildRequest {
		t.Fatalf("queued %v, want %v", got, rebuildRequest)
	}
}

func TestTheProbeTurnsReadyOnlyOnceTheAgentRoutes(t *testing.T) {
	published, applied := make(chan struct{}), make(chan struct{})
	probe := NewProbeServer("127.0.0.1:0", 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	markReadyOnceRouting(ctx, published, applied, probe, logr.Discard())
	if probe.IsReady() {
		t.Fatal("the probe turned ready although nothing was published")
	}
	close(published)
	close(applied)
	markReadyOnceRouting(context.Background(), published, applied, probe, logr.Discard())
	if !probe.IsReady() {
		t.Fatal("the probe stayed unready after the agent started routing")
	}
}
