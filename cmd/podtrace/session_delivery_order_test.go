package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose"
	"github.com/gma1k/podtrace/internal/tracing"
)

func acceptingAPIServer(t *testing.T) *atomic.Int32 {
	t.Helper()
	var created atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			created.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"report","namespace":"ns"}}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "kubeconfig")
	content := `apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: ` + srv.URL + `
contexts:
- name: test
  context:
    cluster: test
    user: test
current-context: test
users:
- name: test
  user: {}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	return &created
}

func TestAConfigMapReportIsDeliveredBeforeTheExportersAreFlushed(t *testing.T) {
	saveSinkGlobals(t)
	created := acceptingAPIServer(t)
	summaryFile = filepath.Join(t.TempDir(), "summary.json")
	terminationMessagePath = ""
	reportTo = "configmap/ns/report"
	deliveredAtFlush := int32(-1)
	withSessionExportStatus(t, func(time.Duration) []tracing.ExporterStatus {
		deliveredAtFlush = created.Load()
		return []tracing.ExporterStatus{{Exporter: "otlp", FailedBatches: 1}}
	})

	if err := finalizeDiagnoseOutputs(context.Background(), "report", diagnose.NewDiagnostician(), time.Time{}); err != nil {
		t.Fatalf("finalizeDiagnoseOutputs = %v", err)
	}

	if deliveredAtFlush != 1 {
		t.Errorf("%d reports delivered when the flush began, want 1", deliveredAtFlush)
	}
	raw, err := os.ReadFile(summaryFile)
	if err != nil {
		t.Fatal(err)
	}
	var summary SessionSummary
	if err := json.Unmarshal(raw, &summary); err != nil || len(summary.Exports) != 1 {
		t.Errorf("summary = %s (%v), want the status after the flush", raw, err)
	}
}

func TestAnObjectStoreReportFileAppearsOnlyAfterTheSummary(t *testing.T) {
	saveSinkGlobals(t)
	dir := t.TempDir()
	t.Setenv(config.EnvArtifactBaseDir, dir)
	original := objectStoreReportFile
	t.Cleanup(func() { objectStoreReportFile = original })
	objectStoreReportFile = filepath.Join(dir, "report.txt")
	summaryFile = filepath.Join(dir, "missing", "summary.json")
	terminationMessagePath = ""
	reportTo = "s3://bucket/reports/"
	withSessionExportStatus(t, func(time.Duration) []tracing.ExporterStatus {
		if _, err := os.Stat(objectStoreReportFile); !os.IsNotExist(err) {
			t.Errorf("the report file appeared before the summary: %v", err)
		}
		return nil
	})

	err := finalizeDiagnoseOutputs(context.Background(), "report", diagnose.NewDiagnostician(), time.Time{})

	if err == nil || !strings.Contains(err.Error(), "summary-file") {
		t.Errorf("finalizeDiagnoseOutputs = %v, want the summary failure", err)
	}
	if _, err := os.Stat(objectStoreReportFile); err != nil {
		t.Errorf("a failed summary kept the report from the uploader: %v", err)
	}
}

func TestTheFlushGetsOnlyWhatTheDeadlineLeaves(t *testing.T) {
	saveSinkGlobals(t)
	summaryFile = filepath.Join(t.TempDir(), "summary.json")
	terminationMessagePath, reportTo = "", ""
	var budget time.Duration
	withSessionExportStatus(t, func(b time.Duration) []tracing.ExporterStatus {
		budget = b
		return nil
	})

	if err := finalizeDiagnoseOutputs(context.Background(), "report", diagnose.NewDiagnostician(), time.Now().Add(12*time.Second)); err != nil {
		t.Fatal(err)
	}

	if want := 12*time.Second - exportFlushReserve; budget > want || budget < want-time.Second {
		t.Errorf("flush budget = %v, want about %v", budget, want)
	}
}

func TestExportFlushBudget(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name     string
		deadline time.Time
		want     time.Duration
	}{
		{"no deadline", time.Time{}, sessionExportFlushTimeout},
		{"distant deadline", now.Add(time.Hour), sessionExportFlushTimeout},
		{"near deadline", now.Add(10 * time.Second), 10*time.Second - exportFlushReserve},
		{"spent deadline", now.Add(-time.Minute), minExportFlush},
	} {
		if got := exportFlushBudget(tt.deadline, now); got != tt.want {
			t.Errorf("%s: budget = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestTracingShutdownBudget(t *testing.T) {
	original := config.ShutdownTimeout
	t.Cleanup(func() { config.ShutdownTimeout = original })
	config.ShutdownTimeout = 5 * time.Second
	now := time.Now()
	for _, tt := range []struct {
		name     string
		deadline time.Time
		want     time.Duration
	}{
		{"no deadline", time.Time{}, 5 * time.Second},
		{"distant deadline", now.Add(time.Hour), 5 * time.Second},
		{"near deadline", now.Add(8 * time.Second), 8*time.Second - processExitReserve},
		{"spent deadline", now.Add(-time.Minute), minTracingShutdown},
	} {
		if got := tracingShutdownBudget(tt.deadline, now); got != tt.want {
			t.Errorf("%s: budget = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestFinishedSessionLeavesTimeForTheJobToComplete(t *testing.T) {
	const jobCompletionLag = 4 * time.Second
	now := time.Now()
	deadline := now.Add(sessionReportMargin)

	flushed := now.Add(exportFlushBudget(deadline, now))
	exited := flushed.Add(tracingShutdownBudget(deadline, flushed))

	if left := deadline.Sub(exited); left <= jobCompletionLag {
		t.Errorf("process exits %v before the deadline, want more than %v", left, jobCompletionLag)
	}
}
