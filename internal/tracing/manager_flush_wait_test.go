package tracing

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
)

func TestFlushDoesNotOutwaitItsDeadlineBehindARunningExport(t *testing.T) {
	m := managerWithOnly(t, func() { config.ZipkinEndpoint = "http://127.0.0.1:1" })
	trackSpan(m, "aabbccddeeff00112233445566778899", "1122334455667788")
	if !m.acquireExport(context.Background()) {
		t.Fatal("a free export slot was refused")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	m.Flush(ctx)

	if took := time.Since(start); took > time.Second {
		t.Fatalf("Flush took %s with a 100ms deadline", took)
	}
	status := m.ExportStatus()
	if len(status) != 1 || status[0].FailedBatches != 1 || !strings.Contains(status[0].LastError, "previous one was still running") {
		t.Fatalf("status = %+v, want the undelivered spans recorded as one failed batch", status)
	}
	if n := len(m.traceTracker.SnapshotForExport(0, true, "zipkin")); n != 1 {
		t.Errorf("%d traces still pending, want the undelivered one offered again", n)
	}
}

func TestFlushThatGivesUpRecordsNothingWhenOnlyDeclinedSpansArePending(t *testing.T) {
	m := managerWithOnly(t, func() { config.ZipkinEndpoint = "http://127.0.0.1:1" })
	m.ProcessEvent(declinedRequest(), nil)
	m.acquireExport(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	m.Flush(ctx)

	if status := m.ExportStatus(); len(status) != 0 {
		t.Fatalf("status = %+v, want none", status)
	}
}

func TestFlushWaitsForARunningExportWithinItsDeadline(t *testing.T) {
	srv, log := recordingServer(t, "none")
	m := managerWithOnly(t, func() { config.ZipkinEndpoint = srv.URL })
	const id = "aabbccddeeff00112233445566778899"
	trackSpan(m, id, "1122334455667788")
	m.acquireExport(context.Background())
	time.AfterFunc(50*time.Millisecond, m.releaseExport)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m.Flush(ctx)

	if got := log.count(id); got != 1 {
		t.Fatalf("the trace was posted %d times, want 1", got)
	}
}
