package resource

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func quietMonitor(t *testing.T, eventChan chan *events.Event) *ResourceMonitor {
	t.Helper()
	rm := newMonitorWithFakeMaps(t, nil, newFakeBPFMap(), eventChan)
	rm.checkInterval = time.Hour
	return rm
}

func nextResourceEvent(t *testing.T, eventChan chan *events.Event) *events.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-eventChan:
			if ev.Type == events.EventResourceLimit {
				return ev
			}
		case <-deadline:
			t.Fatal("the resource event never reached the pipeline")
			return nil
		}
	}
}

func waitInFlight(t *testing.T, rm *ResourceMonitor, resourceType uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rm.pendingMu.Lock()
		inFlight := rm.inFlight[resourceType]
		rm.pendingMu.Unlock()
		if inFlight {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the event was never put in flight")
		}
		runtime.Gosched()
	}
}

func TestAResourceEventReachesAPipelineAFloodKeepsFull(t *testing.T) {
	eventChan := make(chan *events.Event, 8)
	rm := quietMonitor(t, eventChan)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	flood := &events.Event{Type: events.EventDNS}
	go func() {
		for ctx.Err() == nil {
			select {
			case eventChan <- flood:
			default:
				runtime.Gosched()
			}
		}
	}()
	for len(eventChan) < cap(eventChan) {
		runtime.Gosched()
	}

	rm.Start(ctx)
	defer rm.Stop()
	rm.sendResourceEvent(ResourceCPU, &ResourceLimit{LimitBytes: 100, UsageBytes: 99, ResourceType: ResourceCPU}, 99)

	ev := nextResourceEvent(t, eventChan)
	if ev.Error != 99 || ev.TCPState != ResourceCPU {
		t.Fatalf("event = %+v, want cpu at 99%%", ev)
	}
}

func TestAWaitingResourceEventIsReplacedByTheNewerReading(t *testing.T) {
	eventChan := make(chan *events.Event, 1)
	eventChan <- &events.Event{Type: events.EventDNS}
	rm := quietMonitor(t, eventChan)
	limit := &ResourceLimit{LimitBytes: 100, UsageBytes: 90, ResourceType: ResourceMemory}

	rm.sendResourceEvent(ResourceMemory, limit, 30)
	rm.sendResourceEvent(ResourceMemory, limit, 90)
	rm.sendResourceEvent(ResourceCPU, limit, 50)
	<-eventChan

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rm.Start(ctx)
	defer rm.Stop()

	first := nextResourceEvent(t, eventChan)
	second := nextResourceEvent(t, eventChan)
	if first.TCPState != ResourceCPU || first.Error != 50 {
		t.Errorf("first = resource %d at %d%%, want cpu at 50%%", first.TCPState, first.Error)
	}
	if second.TCPState != ResourceMemory || second.Error != 90 {
		t.Errorf("second = resource %d at %d%%, want memory at its newest 90%%", second.TCPState, second.Error)
	}
	select {
	case ev := <-eventChan:
		t.Fatalf("a replaced reading was delivered as well: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestANewerReadingWaitsBehindTheOneInFlight(t *testing.T) {
	eventChan := make(chan *events.Event, 4)
	rm := quietMonitor(t, eventChan)
	limit := &ResourceLimit{LimitBytes: 100, UsageBytes: 40, ResourceType: ResourceMemory}

	rm.pendingMu.Lock()
	rm.inFlight[ResourceMemory] = true
	rm.pendingMu.Unlock()
	rm.sendResourceEvent(ResourceMemory, limit, 40)
	if len(eventChan) != 0 {
		t.Fatal("a newer reading overtook the one in flight")
	}

	rm.delivered(ResourceMemory)
	rm.sendResourceEvent(ResourceMemory, limit, 41)
	if len(eventChan) != 0 {
		t.Fatal("a newer reading overtook the one still waiting")
	}
	waiting := rm.takePending()
	if len(waiting) != 1 || waiting[0].Error != 41 {
		t.Fatalf("waiting = %+v, want only the 41%% reading", waiting)
	}

	rm.delivered(ResourceMemory)
	rm.sendResourceEvent(ResourceIO, &ResourceLimit{LimitBytes: 100, UsageBytes: 10, ResourceType: ResourceIO}, 10)
	if len(eventChan) != 1 {
		t.Fatal("with nothing waiting and room in the channel, the event must go straight in")
	}
}

func TestStoppingAMonitorBlockedOnAStalledPipelineReturns(t *testing.T) {
	for _, stop := range []string{"stop", "cancel"} {
		t.Run(stop, func(t *testing.T) {
			eventChan := make(chan *events.Event)
			rm := quietMonitor(t, eventChan)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rm.Start(ctx)
			rm.sendResourceEvent(ResourceMemory, &ResourceLimit{LimitBytes: 100, UsageBytes: 95, ResourceType: ResourceMemory}, 95)
			waitInFlight(t, rm, ResourceMemory)

			done := make(chan struct{})
			go func() {
				if stop == "stop" {
					rm.Stop()
				} else {
					cancel()
					rm.wg.Wait()
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the monitor hung on a pipeline nobody drains")
			}
		})
	}
}

func TestCancellingAnIdleMonitorEndsDelivery(t *testing.T) {
	rm := quietMonitor(t, make(chan *events.Event, 1))
	ctx, cancel := context.WithCancel(context.Background())
	rm.Start(ctx)
	cancel()
	done := make(chan struct{})
	go func() { rm.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("delivery outlived its context")
	}
}

func TestASupersededReadingIsReportedAsADrop(t *testing.T) {
	eventChan := make(chan *events.Event)
	rm := quietMonitor(t, eventChan)
	reported := map[string]int{}
	rm.SetDropReporter(func(reason string, n int) { reported[reason] += n })
	limit := &ResourceLimit{LimitBytes: 100, UsageBytes: 50, ResourceType: ResourceMemory}

	rm.sendResourceEvent(ResourceMemory, limit, 50)
	if len(reported) != 0 {
		t.Fatalf("a first waiting reading is not a drop: %v", reported)
	}
	rm.sendResourceEvent(ResourceMemory, limit, 60)
	rm.sendResourceEvent(ResourceMemory, limit, 70)
	rm.sendResourceEvent(ResourceCPU, limit, 10)
	if got := reported[ResourceReadingReplacedReason]; got != 2 || len(reported) != 1 {
		t.Fatalf("reported = %v, want two %s drops", reported, ResourceReadingReplacedReason)
	}
}
