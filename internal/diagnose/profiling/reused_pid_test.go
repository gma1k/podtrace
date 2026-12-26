package profiling

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/diagnose/tracker"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/processorigin"
)

const kernelThreadFlags = "2129984"

func TestAReusedPidsCPUTimeIsNotReported(t *testing.T) {
	ticks := clockTicksPerSecond()
	fakeProcWithProcess(t, 4400, 95*ticks, 2*ticks, "100.00 1.00\n")
	event := func(at time.Duration) []*events.Event {
		return []*events.Event{{PID: 4400, ProcessName: "api", Type: events.EventRead, Timestamp: uint64(at)}}
	}
	reused := GenerateProcessCPUReport(event(50*time.Second), 30*time.Second, nil)
	if strings.Contains(reused, "2.00s") || !strings.Contains(reused, "it exited before sampling") {
		t.Errorf("another process's CPU time is reported under the pid:\n%s", reused)
	}
	own := GenerateProcessCPUReport(event(96*time.Second), 30*time.Second, nil)
	if !strings.Contains(own, "PID 4400 (api):") || !strings.Contains(own, "2.00s") {
		t.Errorf("the process's own CPU time is missing:\n%s", own)
	}
}

func TestAReusedPidIsNotClassifiedByItsNewHolder(t *testing.T) {
	dir := emptyProc(t)
	writeStat(t, dir, 4401, "kworker/0:1", kernelThreadFlags)
	report := func(at uint64) string {
		evs := []*events.Event{{PID: 4401, ProcessName: "api", Type: events.EventRead, Timestamp: at}}
		return GenerateProcessCPUReport(evs, 10*time.Second, map[uint32]uint64{4401: 1_000_000_000})
	}
	if got := report(1); strings.Contains(got, "System/Kernel") || !strings.Contains(got, "PID 4401 (api):") {
		t.Errorf("a tenant's process is listed as the kernel thread now holding its pid:\n%s", got)
	}
	if got := report(uint64(time.Hour)); !strings.Contains(got, "ernel") {
		t.Errorf("the thread itself is not listed as one:\n%s", got)
	}
}

func TestAPidHeldByAnotherProcessCountsAsExited(t *testing.T) {
	dir := emptyProc(t)
	writeStat(t, dir, 4402, "other", "0")
	got := cpuUnavailable([]tracker.PidInfo{{Pid: 4402, Origin: processorigin.Origin{PID: 4402, AtNS: 1}}}, &processorigin.Checker{})
	if !strings.Contains(got, "it exited before sampling") {
		t.Errorf("got %q", got)
	}
}
