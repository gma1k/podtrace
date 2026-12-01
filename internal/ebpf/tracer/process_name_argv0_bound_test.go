package tracer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/validation"
)

func TestAHugeArgv0FallsBackToTheKernelComm(t *testing.T) {
	tr, base := nameTestTracer(t)
	fakeProcess(t, base, 4242, "sleep", 100)
	if err := os.WriteFile(filepath.Join(base, "4242", "cmdline"), []byte(strings.Repeat("A", 131071)+"\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := tr.getProcessNameQuick(4242); got != "sleep" {
		t.Fatalf("name = %q (len %d), want the kernel comm", got[:min(len(got), 32)], len(got))
	}
	if cached, ok := tr.processNameCache.GetProcess(4242, 100); !ok || cached != "sleep" {
		t.Errorf("cached name = %d bytes, %v; want the kernel comm", len(cached), ok)
	}
}

func TestALongArgv0BasenameIsCappedBeforeItIsCached(t *testing.T) {
	tr, base := nameTestTracer(t)
	fakeProcess(t, base, 4242, "worker", 100)
	if err := os.WriteFile(filepath.Join(base, "4242", "cmdline"), []byte("/opt/"+strings.Repeat("B", 3000)+"\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := tr.getProcessNameQuick(4242)
	if got != strings.Repeat("B", validation.MaxProcessNameLength) {
		t.Fatalf("name is %d bytes, want the basename cut to %d", len(got), validation.MaxProcessNameLength)
	}
	if cached, _ := tr.processNameCache.GetProcess(4242, 100); len(cached) != validation.MaxProcessNameLength {
		t.Errorf("cached name is %d bytes", len(cached))
	}
}

func TestAnArgv0WithoutADirectoryIsUsedAsIs(t *testing.T) {
	tr, base := nameTestTracer(t)
	fakeProcess(t, base, 4242, "worker", 100)
	if err := os.WriteFile(filepath.Join(base, "4242", "cmdline"), []byte("gunicorn\x00-w\x004\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := tr.getProcessNameQuick(4242); got != "gunicorn" {
		t.Fatalf("name = %q", got)
	}
}
