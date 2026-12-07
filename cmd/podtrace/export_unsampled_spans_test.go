package main

import (
	"testing"

	"github.com/spf13/cobra"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/pkg/exporter/bundle"
)

func keepExportUnsampledSpans(t *testing.T) {
	t.Helper()
	origFlag := exportUnsampledSpans
	origConfig := config.ExportUnsampledSpans
	t.Cleanup(func() {
		exportUnsampledSpans = origFlag
		config.ExportUnsampledSpans = origConfig
	})
}

func TestTheSessionBundleTurnsOnUnsampledExport(t *testing.T) {
	keepExportUnsampledSpans(t)
	defer resetTracingConfig()
	config.ExportUnsampledSpans = false

	mustApplyPayload(t, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "otel:4318", ExportUnsampledSpans: true})

	if !config.ExportUnsampledSpans {
		t.Fatal("exportUnsampledSpans in the session bundle did not reach the tracing configuration")
	}
}

func TestASessionBundleWithoutTheFieldFollowsTheUpstreamDecision(t *testing.T) {
	keepExportUnsampledSpans(t)
	defer resetTracingConfig()
	config.ExportUnsampledSpans = false

	mustApplyPayload(t, &bundle.Payload{Type: bundle.TypeOTLP, Endpoint: "otel:4318"})

	if config.ExportUnsampledSpans {
		t.Fatal("a bundle without exportUnsampledSpans turned it on")
	}
}

func TestTheExportUnsampledSpansFlag(t *testing.T) {
	restoreTracingFlagGlobals(t)
	keepExportUnsampledSpans(t)
	defer resetTracingConfig()

	enableTracing = true
	cmd := &cobra.Command{}
	cmd.Flags().BoolVar(&exportUnsampledSpans, "tracing-export-unsampled-spans", false, "")
	config.ExportUnsampledSpans = false
	if err := applyTracingFlags(cmd); err != nil {
		t.Fatalf("applyTracingFlags: %v", err)
	}
	if config.ExportUnsampledSpans {
		t.Fatal("an unset flag changed the configuration")
	}

	if err := cmd.Flags().Set("tracing-export-unsampled-spans", "true"); err != nil {
		t.Fatal(err)
	}
	if err := applyTracingFlags(cmd); err != nil {
		t.Fatalf("applyTracingFlags: %v", err)
	}
	if !config.ExportUnsampledSpans {
		t.Fatal("--tracing-export-unsampled-spans did not reach the tracing configuration")
	}
}
