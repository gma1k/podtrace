package events

import (
	"runtime"
	"strings"
	"testing"
)

func TestHeapBytesGrowsWithTheStackAndEveryString(t *testing.T) {
	empty := (&Event{}).HeapBytes()
	for name, e := range map[string]*Event{
		"stack": {Stack: make([]uint64, 2)}, "source": {PeerSrcIP: "x"}, "peer": {PeerDstIP: "x"},
		"process": {ProcessName: "x"}, "target": {Target: "x"}, "details": {Details: "x"}, "trace": {TraceID: "x"},
		"span": {SpanID: "x"}, "parent": {ParentSpanID: "x"}, "state": {TraceState: "x"}, "method": {HTTPMethod: "x"},
	} {
		if got := e.HeapBytes(); got != empty+16 {
			t.Errorf("%s: %d bytes, want 16 above the empty event's %d", name, got, empty)
		}
	}
}

func TestHeapBytesCoversWhatTheAllocatorGives(t *testing.T) {
	for _, size := range []int{1, 100, 300, 600, 5000} {
		const n = 2000
		keep := make([]*Event, n)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for i := range keep {
			keep[i] = &Event{Details: strings.Repeat("d", size)}
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		each := (float64(after.HeapAlloc) - float64(before.HeapAlloc)) / n
		if got := float64(keep[0].HeapBytes()); got < each*0.93 || got > each*1.3 {
			t.Errorf("details of %d bytes: estimated %.0f, the heap holds %.0f", size, got, each)
		}
		runtime.KeepAlive(keep)
	}
}

func TestOnlyStacksThatAreReadCount(t *testing.T) {
	const floor = 1_000_000
	for _, c := range []struct {
		name        string
		event       Event
		min         int64
		shown, read bool
	}{
		{"fast send", Event{Type: EventTCPSend, LatencyNS: floor - 1}, floor, false, false},
		{"slow send", Event{Type: EventTCPSend, LatencyNS: floor}, floor, true, true},
		{"fast lock", Event{Type: EventLockContention}, floor, true, true},
		{"fast query", Event{Type: EventDBQuery}, floor, true, true},
		{"fast context switch", Event{Type: EventSchedSwitch}, floor, false, true},
		{"no floor", Event{Type: EventTCPSend}, 0, true, true},
		{"negative floor", Event{Type: EventTCPSend}, -1, true, true},
	} {
		if got := c.event.StackShown(c.min); got != c.shown {
			t.Errorf("%s: shown = %v", c.name, got)
		}
		if got := c.event.StackRead(c.min); got != c.read {
			t.Errorf("%s: read = %v", c.name, got)
		}
	}
}
