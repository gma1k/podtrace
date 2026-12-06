package clock

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAnImpreciseReadingDoesNotMoveAPreciseAnchor(t *testing.T) {
	f := installFakeClock(t, 1_000*int64(time.Second))
	MonotonicToWallOffset()

	f.offset += 5 * int64(time.Millisecond)
	f.bracket = 10 * int64(time.Millisecond)
	f.at = f.at.Add(recheckInterval)
	if got := MonotonicToWallOffset(); got != 1_000*int64(time.Second) {
		t.Fatalf("offset = %d, want the anchor kept against a preempted reading", got)
	}

	f.bracket = 0
	f.at = f.at.Add(recheckInterval)
	if got := MonotonicToWallOffset(); got != f.offset {
		t.Fatalf("offset = %d, want a precise reading of the step followed", got)
	}
}

func TestAPreciseReadingReplacesAnImpreciseFirstAnchor(t *testing.T) {
	f := installFakeClock(t, 1_000*int64(time.Second))
	f.bracket = 10 * int64(time.Millisecond)
	if got := MonotonicToWallOffset(); got != f.offset {
		t.Fatalf("first offset = %d, want the only reading there is", got)
	}

	f.offset += int64(time.Millisecond) / 2
	f.bracket = 0
	f.at = f.at.Add(recheckInterval)
	if got := MonotonicToWallOffset(); got != f.offset {
		t.Fatalf("offset = %d, want the imprecise anchor replaced within the step threshold", got)
	}

	f.offset += int64(time.Millisecond) / 2
	f.at = f.at.Add(recheckInterval)
	if got := MonotonicToWallOffset(); got == f.offset {
		t.Fatal("a precise anchor moved within the step threshold")
	}
}

func TestAFailedReadingKeepsAnImpreciseAnchor(t *testing.T) {
	f := installFakeClock(t, 1_000*int64(time.Second))
	f.bracket = 10 * int64(time.Millisecond)
	MonotonicToWallOffset()
	f.ok = false
	f.at = f.at.Add(recheckInterval)
	if got := MonotonicToWallOffset(); got != 1_000*int64(time.Second) {
		t.Fatalf("offset = %d, want the anchor kept", got)
	}
	if a := current.Load(); a.precise {
		t.Fatal("a failed reading made the anchor precise")
	}
}

func scriptedMonotonic(t *testing.T, readsNS ...int64) *int {
	t.Helper()
	orig := clockGettime
	t.Cleanup(func() { clockGettime = orig })
	calls := 0
	clockGettime = func(_ int32, ts *unix.Timespec) error {
		ns := readsNS[calls]
		calls++
		*ts = unix.NsecToTimespec(ns)
		return nil
	}
	return &calls
}

func TestMeasureOffsetRetriesAPreemptedReading(t *testing.T) {
	ms := int64(time.Millisecond)
	calls := scriptedMonotonic(t, 0, 20*ms, 100*ms, 100*ms+10, 0, 0)
	r, ok := measureOffset()
	if !ok || r.bracketNS != 10 || !r.precise() {
		t.Fatalf("reading = %+v, %v; want the uninterrupted second reading", r, ok)
	}
	if *calls != 4 {
		t.Fatalf("read the clock %d times, want to stop at the first precise reading", *calls)
	}
}

func TestMeasureOffsetKeepsTheTightestOfImpreciseReadings(t *testing.T) {
	ms := int64(time.Millisecond)
	scriptedMonotonic(t, 0, 20*ms, 100*ms, 105*ms, 200*ms, 230*ms)
	r, ok := measureOffset()
	if !ok || r.bracketNS != 5*ms || r.precise() {
		t.Fatalf("reading = %+v, %v; want the 5ms bracket, marked imprecise", r, ok)
	}
}
