package tracker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/procfs"
)

func TestAHugeArgv0IsNotTakenAsTheProcessName(t *testing.T) {
	dir := t.TempDir()
	previous := config.ProcBasePath
	config.SetProcBasePath(dir)
	procfs.ResetForTesting()
	t.Cleanup(func() {
		config.SetProcBasePath(previous)
		procfs.ResetForTesting()
	})
	pidDir := filepath.Join(dir, "1234")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(strings.Repeat("A", 131071)+"\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tsleep\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := getProcessName(1234); got != "sleep" {
		t.Errorf("name = %d bytes, want the status name", len(got))
	}
}
