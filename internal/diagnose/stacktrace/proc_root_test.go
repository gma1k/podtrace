package stacktrace

import (
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/procfs"
)

func pointProcfsAt(t *testing.T, dir string) func() {
	t.Helper()
	original := config.ProcBasePath
	config.ProcBasePath = dir
	procfs.ResetForTesting()
	return func() {
		config.ProcBasePath = original
		procfs.ResetForTesting()
	}
}
