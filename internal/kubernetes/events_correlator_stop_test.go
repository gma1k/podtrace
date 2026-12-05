package kubernetes

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestStopReturnsOnlyAfterTheWatchGoroutineHasExited(t *testing.T) {
	orig := rewatchBackoff
	rewatchBackoff = time.Millisecond
	t.Cleanup(func() { rewatchBackoff = orig })

	first := watch.NewRaceFreeFake()
	replacement := watch.NewRaceFreeFake()
	rewatching := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	cs := fake.NewSimpleClientset()
	cs.PrependWatchReactor("events", func(k8stesting.Action) (bool, watch.Interface, error) {
		if calls.Add(1) == 1 {
			return true, first, nil
		}
		close(rewatching)
		<-release
		return true, replacement, nil
	})

	ec := NewEventsCorrelator(cs, "api-0", "shop")
	if err := ec.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	first.Stop()
	<-rewatching

	stopped := make(chan struct{})
	go func() {
		ec.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while the watch goroutine was still re-watching")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the re-watch completed")
	}
	if !replacement.IsStopped() {
		t.Error("the watcher installed by the re-watch was left running after Stop")
	}
	if calls.Load() != 2 {
		t.Errorf("watch was called %d times after Stop, want no further re-watch", calls.Load())
	}
}

func TestStopBeforeStartReturnsImmediately(t *testing.T) {
	ec := NewEventsCorrelator(fake.NewSimpleClientset(), "api-0", "shop")
	done := make(chan struct{})
	go func() {
		ec.Stop()
		ec.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop on a correlator that never started blocked")
	}
}
