//go:build bpf_loadtest && linux

package tracer

import (
	"testing"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
)

func TestKernelEveryFexitReturnLoadsWithAndWithoutTheHelper(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	if !tracingProgramsAvailable() {
		t.Skip("no tracing programs on this kernel")
	}
	for name, available := range map[string]bool{"as the kernel has it": funcRetAvailable(), "without the helper": false} {
		t.Run(name, func(t *testing.T) {
			withFuncRet(t, available)
			tr, err := NewTracer()
			if err != nil {
				t.Fatalf("cannot load the podtrace object here: %v", err)
			}
			t.Cleanup(func() { _ = tr.Stop() })
			for _, name := range probes.ReturnTracingPrograms() {
				if tr.collection.Programs[name] == nil {
					t.Errorf("%s was dropped on a kernel that can load it", name)
				}
			}
		})
	}
}
