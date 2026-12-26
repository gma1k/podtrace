// Package clock anchors BPF timestamps to wall-clock time.
//
// bpf_ktime_get_ns() returns nanoseconds since boot on CLOCK_MONOTONIC, not
// nanoseconds since the Unix epoch.
package clock

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/gma1k/podtrace/internal/safeconv"
	"golang.org/x/sys/unix"
)

const (
	recheckInterval = time.Second

	stepThreshold = int64(time.Millisecond)

	offsetAttempts = 3
)

type anchor struct {
	offset    int64
	checkedAt time.Time
	precise   bool
}

// reading is one measured offset. bracketNS is how far apart the two
// monotonic reads around the wall clock were: the offset can be wrong by up
// to half of it, and a goroutine preempted between them widens it to
// milliseconds.
type reading struct {
	offset    int64
	bracketNS int64
}

func (r reading) precise() bool { return r.bracketNS <= stepThreshold }

var (
	current      atomic.Pointer[anchor]
	now          = time.Now
	sampleOffset = measureOffset
	clockGettime = unix.ClockGettime
)

// measureOffset reads CLOCK_MONOTONIC either side of the wall clock and
// pairs the wall reading with their midpoint, retrying when the reads were
// far apart and returning the tightest reading it got.
func measureOffset() (reading, bool) {
	var best reading
	for attempt := 0; attempt < offsetAttempts; attempt++ {
		r, ok := readOffset()
		if !ok {
			return reading{}, false
		}
		if attempt == 0 || r.bracketNS < best.bracketNS {
			best = r
		}
		if best.precise() {
			break
		}
	}
	return best, true
}

func readOffset() (reading, bool) {
	var before, after unix.Timespec
	if err := clockGettime(unix.CLOCK_MONOTONIC, &before); err != nil {
		return reading{}, false
	}
	wallNS := time.Now().UnixNano()
	if err := clockGettime(unix.CLOCK_MONOTONIC, &after); err != nil {
		return reading{}, false
	}
	beforeNS := before.Sec*int64(time.Second) + before.Nsec
	afterNS := after.Sec*int64(time.Second) + after.Nsec
	return reading{offset: wallNS - (beforeNS + (afterNS-beforeNS)/2), bracketNS: afterNS - beforeNS}, true
}

// MonotonicToWallOffset returns the offset in nanoseconds between wall-clock
// time (time.Now().UnixNano()) and CLOCK_MONOTONIC (the clock behind
// bpf_ktime_get_ns()).
func MonotonicToWallOffset() int64 {
	t := now()
	a := current.Load()
	if a != nil && t.Sub(a.checkedAt) < recheckInterval {
		return a.offset
	}
	measured, ok := sampleOffset()
	next := &anchor{checkedAt: t}
	switch {
	case !ok && a == nil:
		next.offset = 0
	case !ok:
		next.offset, next.precise = a.offset, a.precise
	case a == nil:
		next.offset, next.precise = measured.offset, measured.precise()
	case !measured.precise():
		next.offset, next.precise = a.offset, a.precise
	case a.precise && absDiff(measured.offset, a.offset) <= stepThreshold:
		next.offset, next.precise = a.offset, true
	default:
		next.offset, next.precise = measured.offset, true
	}
	current.Store(next)
	return next.offset
}

// clockBoottime is CLOCK_BOOTTIME, which only Linux has and x/sys/unix only
// names there; anywhere else reading it fails.
const clockBoottime = 7

// SuspendedNS is how long the machine has been suspended since boot, in
// nanoseconds: what CLOCK_BOOTTIME, behind the start times in /proc, counts
// and CLOCK_MONOTONIC, behind bpf_ktime_get_ns(), does not.
func SuspendedNS() uint64 {
	var monotonic, boottime unix.Timespec
	if err := clockGettime(unix.CLOCK_MONOTONIC, &monotonic); err != nil {
		return 0
	}
	if err := clockGettime(clockBoottime, &boottime); err != nil {
		return 0
	}
	suspended := (boottime.Sec-monotonic.Sec)*int64(time.Second) + (boottime.Nsec - monotonic.Nsec)
	if suspended <= stepThreshold {
		return 0
	}
	return uint64(suspended)
}

func absDiff(a, b int64) int64 {
	if a > b {
		return a - b
	}
	return b - a
}

// BPFTimestampToWall converts a bpf_ktime_get_ns() timestamp (nanoseconds
// since boot, CLOCK_MONOTONIC) to a wall-clock time.Time.
func BPFTimestampToWall(bpfNS uint64) time.Time {
	if bpfNS > math.MaxInt64 {
		bpfNS = math.MaxInt64
	}
	return time.Unix(0, safeconv.AddInt64(int64(bpfNS), MonotonicToWallOffset()))
}

// WallToBPFTimestamp converts a wall-clock time.Time to the bpf_ktime_get_ns()
// timestamp that BPFTimestampToWall would map back to it.
func WallToBPFTimestamp(t time.Time) uint64 {
	bpfNS := t.UnixNano() - MonotonicToWallOffset()
	if bpfNS < 0 {
		return 0
	}
	return uint64(bpfNS)
}
