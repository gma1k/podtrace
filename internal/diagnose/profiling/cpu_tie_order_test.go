package profiling

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

func TestProcessesWithEqualCPUAreRankedByNameThenPid(t *testing.T) {
	n := config.TopProcessesLimit*2 + 6
	evs := make([]*events.Event, 0, n)
	kernel := make(map[uint32]uint64, n)
	for i := 0; i < n; i++ {
		pid := uint32(4100000 + i)
		name := fmt.Sprintf("worker-%02d", (n-i)%(n/2))
		evs = append(evs, &events.Event{PID: pid, ProcessName: name, Type: events.EventTCPSend})
		kernel[pid] = 5_000_000
	}
	first := GenerateProcessCPUReport(evs, 10*time.Second, kernel)
	for i := 0; i < 20; i++ {
		if got := GenerateProcessCPUReport(evs, 10*time.Second, kernel); got != first {
			t.Fatalf("report changed between runs:\n%s\nvs\n%s", first, got)
		}
	}
	var shown []string
	for _, line := range strings.Split(first, "\n") {
		if strings.Contains(line, "PID ") {
			shown = append(shown, strings.TrimSpace(line))
		}
	}
	if len(shown) != config.TopProcessesLimit*2 {
		t.Fatalf("shown %d processes, want %d:\n%s", len(shown), config.TopProcessesLimit*2, first)
	}
	if !strings.HasPrefix(shown[0], "PID 4100000 (worker-00)") || !strings.HasPrefix(shown[1], fmt.Sprintf("PID %d (worker-00)", 4100000+n/2)) {
		t.Fatalf("ranking does not start with worker-00 by pid:\n%s", first)
	}
}
