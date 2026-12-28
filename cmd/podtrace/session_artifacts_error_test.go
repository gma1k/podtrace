package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose"
)

func TestFinalizeDiagnoseOutputsAggregatesSinkErrors(t *testing.T) {
	saveSinkGlobals(t)
	t.Setenv(config.EnvArtifactBaseDir, "")

	dir := t.TempDir()
	summaryFile = filepath.Join(dir, "missing-summary-dir", "summary.json")
	terminationMessagePath = filepath.Join(dir, "missing-term-dir", "term.json")
	reportTo = ""

	err := finalizeDiagnoseOutputs(context.Background(), "report body", diagnose.NewDiagnostician(), time.Time{})
	if err == nil {
		t.Fatal("expected an aggregated error when both file sinks fail")
		return
	}
	if !strings.Contains(err.Error(), "summary-file:") {
		t.Errorf("expected summary-file failure in aggregated error, got %v", err)
	}
	if !strings.Contains(err.Error(), "termination-message:") {
		t.Errorf("expected termination-message failure in aggregated error, got %v", err)
	}
}
