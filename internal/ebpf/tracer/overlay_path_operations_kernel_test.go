//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

const (
	overlayWorkerDir  = "PODTRACE_OVERLAY_WORKER_DIR"
	overlayWorkerMode = "PODTRACE_OVERLAY_WORKER_MODE"
	overlayFiles      = 20
)

func overlayFile(kind string, i int) string {
	return filepath.Join("image", kind, fmt.Sprintf("file-%d", i))
}

func TestKernelOverlayWorker(t *testing.T) {
	dir := os.Getenv(overlayWorkerDir)
	if dir == "" {
		t.Skip("only runs as the child of the overlay kernel test")
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < overlayFiles; i++ {
		var err error
		switch os.Getenv(overlayWorkerMode) {
		case "unlink":
			err = unix.Unlink(filepath.Join(dir, overlayFile("unlinked", i)))
		case "rename":
			err = unix.Rename(filepath.Join(dir, overlayFile("renamed", i)), filepath.Join(dir, overlayFile("moved", i)))
		case "recreate":
			path := filepath.Join(dir, overlayFile("recreated", i))
			if err = unix.Unlink(path); err == nil {
				err = os.WriteFile(path, []byte("new"), 0o600)
			}
		case "modify":
			err = unix.Chmod(filepath.Join(dir, overlayFile("modified", i)), 0o600)
			if err == nil {
				err = os.WriteFile(filepath.Join(dir, overlayFile("nested", i), "new"), []byte("new"), 0o600)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("done")
	syscall.Exit(0)
}

func mountOverlay(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if err := unix.Mount("tmpfs", base, "tmpfs", 0, ""); err != nil {
		t.Skipf("cannot mount a tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(base, unix.MNT_DETACH) })
	for _, d := range []string{"upper", "work", "merged", "lower/image/moved"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < overlayFiles; i++ {
		for _, kind := range []string{"unlinked", "renamed", "recreated", "modified"} {
			path := filepath.Join(base, "lower", overlayFile(kind, i))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(kind), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(base, "lower", overlayFile("nested", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	merged := filepath.Join(base, "merged")
	options := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		filepath.Join(base, "lower"), filepath.Join(base, "upper"), filepath.Join(base, "work"))
	if err := unix.Mount("overlay", merged, "overlay", 0, options); err != nil {
		t.Skipf("no overlayfs here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })
	return merged
}

func TestKernelOverlayfsInternalPathOperationsAreNotTheApplications(t *testing.T) {
	merged := mountOverlay(t)
	for _, tc := range []struct {
		mode             string
		unlinks, renames uint64
	}{
		{"unlink", overlayFiles, 0},
		{"rename", 0, overlayFiles},
		{"recreate", overlayFiles, 0},
		{"modify", 0, 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			w := newFSWorker(t, "overlay-"+tc.mode)
			tr := fsTracer(t, "fentry", w)
			if err := tr.SetKernelAggregationMode(kernelagg.ModeBypass); err != nil {
				t.Fatal(err)
			}
			runInCgroup(t, w.cgroup, "TestKernelOverlayWorker", overlayWorkerDir+"="+merged, overlayWorkerMode+"="+tc.mode)
			rows, err := tr.DrainKernelMetrics()
			if err != nil {
				t.Fatal(err)
			}
			got := fsRows(rows, w.id)
			if n := got[events.EventUnlink].Count; n != tc.unlinks {
				t.Errorf("unlinks = %d, want the application's %d", n, tc.unlinks)
			}
			if n := got[events.EventRename].Count; n != tc.renames {
				t.Errorf("renames = %d, want the application's %d", n, tc.renames)
			}
		})
	}
}
