//go:build bpf_loadtest && linux

package tracer

import (
	"bytes"
	"debug/elf"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
)

func noteBuildID(t *testing.T, path string) []byte {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = f.Close() }()
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE {
			continue
		}
		data := make([]byte, p.Filesz)
		if _, err := p.ReadAt(data, 0); err != nil {
			t.Fatal(err)
		}
		for len(data) >= 12 {
			namesz := f.ByteOrder.Uint32(data[0:4])
			descsz := f.ByteOrder.Uint32(data[4:8])
			typ := f.ByteOrder.Uint32(data[8:12])
			name := 12 + (int(namesz)+3)&^3
			end := name + (int(descsz)+3)&^3
			if end > len(data) {
				break
			}
			if typ == 3 && namesz == 4 && string(data[12:15]) == "GNU" {
				return data[name : name+int(descsz)]
			}
			data = data[end:]
		}
	}
	t.Skipf("%s has no GNU build ID in a PT_NOTE segment", path)
	return nil
}

func spinningShell(t *testing.T) (string, *exec.Cmd) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	resolved, err := filepath.EvalSymlinks(sh)
	if err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(resolved, "-c", "i=0; while :; do i=$((i+1)); done")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return resolved, cmd
}

func TestKernelTheSamplerRecordsFramesOfACProgramByItsBuildID(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	if !oncpu.StacksRecordBuildIDs(tr.collection.Maps[oncpu.StacksMapName]) {
		t.Fatal("the loaded stack map does not record build IDs on a kernel that offers them")
	}
	if err := tr.collection.Maps["target_cgroup_ids"].Put(ownCgroupID(t), uint8(1)); err != nil {
		t.Fatalf("target this process: %v", err)
	}
	if _, err := tr.StartOnCPUSampler(); err != nil {
		t.Skipf("no on-CPU sampler here: %v", err)
	}
	if _, err := tr.DrainOnCPUSamples(); err != nil {
		t.Fatal(err)
	}
	shell, cmd := spinningShell(t)
	want := noteBuildID(t, shell)
	time.Sleep(2 * time.Second)

	drained, err := tr.DrainOnCPUSamples()
	if err != nil {
		t.Fatal(err)
	}
	located := 0
	for _, s := range drained.Samples {
		if s.PID != uint32(cmd.Process.Pid) {
			continue
		}
		for _, f := range s.Frames {
			if f.HasBuildID && bytes.HasPrefix(f.BuildID[:], want) {
				located++
			}
		}
	}
	if located == 0 {
		t.Fatalf("no frame of %d samples carried %s's build ID %x", len(drained.Samples), shell, want)
	}
}
