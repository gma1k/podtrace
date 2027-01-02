package ebpf

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTheProgramsCallNoLoopHelperTheOldestKernelLacks(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "..", "bpf", "*.[ch]"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("no BPF sources found: %v", err)
	}
	for _, source := range sources {
		name := filepath.Base(source)
		for _, helper := range []string{"bpf_loop(", "bpf_for(", "bpf_repeat(", "bpf_for_each("} {
			if strings.Contains(bpfSource(t, name), helper) {
				t.Errorf("%s uses %s), which 5.15 lacks, so its programs would not load there", name, helper)
			}
		}
	}
}
