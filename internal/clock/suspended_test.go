package clock

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func withClocks(t *testing.T, monotonic, boottime time.Duration, failing int32) {
	t.Helper()
	orig := clockGettime
	t.Cleanup(func() { clockGettime = orig })
	clockGettime = func(id int32, ts *unix.Timespec) error {
		if id == failing {
			return errors.New("no such clock")
		}
		at := monotonic
		if id == clockBoottime {
			at = boottime
		}
		*ts = unix.NsecToTimespec(int64(at))
		return nil
	}
}

func TestSuspendedTimeIsWhatOnlyTheBootClockCounted(t *testing.T) {
	for _, c := range []struct {
		name                string
		monotonic, boottime time.Duration
		failing             int32
		want                time.Duration
	}{
		{"suspended an hour", 90 * time.Minute, 150*time.Minute + 7, -1, time.Hour + 7},
		{"never suspended", time.Hour, time.Hour + 300, -1, 0},
		{"boot clock behind", time.Hour, time.Minute, -1, 0},
		{"no monotonic clock", 0, time.Hour, unix.CLOCK_MONOTONIC, 0},
		{"no boot clock", time.Hour, 0, clockBoottime, 0},
	} {
		withClocks(t, c.monotonic, c.boottime, c.failing)
		if got := SuspendedNS(); got != uint64(c.want) {
			t.Errorf("%s: suspended %v, want %v", c.name, time.Duration(got), c.want)
		}
	}
}
