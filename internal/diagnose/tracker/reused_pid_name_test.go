package tracker

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/processorigin"
)

func TestAnUnnamedProcessIsNotNamedAfterTheOneNowHoldingItsPid(t *testing.T) {
	base := t.TempDir()
	orig := config.ProcBasePath
	config.SetProcBasePath(base)
	t.Cleanup(func() { config.SetProcBasePath(orig) })
	if err := os.MkdirAll(filepath.Join(base, "4500"), 0o750); err != nil {
		t.Fatal(err)
	}
	stat := "4500 (secret-job) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1000 0 0"
	if err := os.WriteFile(filepath.Join(base, "4500", "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	named := func(at time.Duration) string {
		return AnalyzeProcessActivity([]*events.Event{{PID: 4500, Type: events.EventRead, Timestamp: uint64(at)}})[0].Name
	}
	if got := named(time.Second); got != "unknown" {
		t.Errorf("named %q after a process started later", got)
	}
	if got := named(time.Hour); got != "secret-job" {
		t.Errorf("named %q, want its own name", got)
	}
}

func TestAProcessIsKnownByItsLatestSightingWithACgroup(t *testing.T) {
	first := processorigin.Origin{PID: 1, CgroupID: 7, AtNS: 10}
	second := processorigin.Origin{PID: 1, AtNS: 20}
	want := processorigin.Origin{PID: 1, CgroupID: 7, AtNS: 20}
	for _, got := range []processorigin.Origin{laterOrigin(first, second), laterOrigin(second, first)} {
		if got != want {
			t.Errorf("origin = %+v, want %+v", got, want)
		}
	}
}
