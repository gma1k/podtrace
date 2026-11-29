package probes

import (
	"slices"
	"testing"
)

func TestPoolProbeConfigsKeepAcquireAndReleaseOnly(t *testing.T) {
	for _, cfg := range databaseProbeConfigs() {
		if cfg.acquireProg == "" || cfg.releaseProg == "" {
			t.Errorf("%s lost its acquire/release lifecycle probes", cfg.name)
		}
		if slices.Contains(cfg.acquireSymbols, "sqlite3_step") || cfg.releaseSymbol == "sqlite3_step" {
			t.Errorf("%s hooks sqlite3_step, whose gap after prepare is a statement's age, not a pool wait", cfg.name)
		}
	}
}

func TestSQLiteStepIsNotAttachedAsAPoolProbe(t *testing.T) {
	for _, prog := range []string{"uprobe_sqlite3_step", "uretprobe_sqlite3_step"} {
		if _, ok := probeGroupMap[prog]; ok {
			t.Errorf("%s is still grouped; sqlite has no pool, so the prepare-to-step gap is not a pool wait", prog)
		}
	}
}
