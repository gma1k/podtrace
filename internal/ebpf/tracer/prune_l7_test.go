package tracer

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestTheL7SwitchRemovesOnlyProgramsWithAParser(t *testing.T) {
	programs := map[string]*ebpf.ProgramSpec{
		"kprobe_tcp_connect": {Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol("kprobe_tcp_connect"), asm.Return()}},
	}
	for parser := range l7ParserFunctions {
		programs["l7_"+parser] = &ebpf.ProgramSpec{Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0).WithSymbol("l7_" + parser), asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol(parser), asm.Return(),
		}}
	}
	for _, tc := range []struct {
		value string
		want  int
	}{{"", len(programs)}, {"0", len(programs)}, {"1", 1}} {
		t.Run("value "+tc.value, func(t *testing.T) {
			t.Setenv("PODTRACE_FORCE_DISABLE_L7", tc.value)
			spec := &ebpf.CollectionSpec{Programs: maps.Clone(programs)}
			pruneL7ProbesIfDisabled(spec)
			if len(spec.Programs) != tc.want || spec.Programs["kprobe_tcp_connect"] == nil {
				t.Errorf("%d programs left, want %d including the L4 one", len(spec.Programs), tc.want)
			}
		})
	}
}

func TestTheL7SwitchNamesFunctionsTheProgramsHave(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "..", "..", "bpf", "*.[ch]"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("no BPF sources found: %v", err)
	}
	var text strings.Builder
	for _, source := range sources {
		content, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		text.Write(content)
	}
	for parser := range l7ParserFunctions {
		if !strings.Contains(text.String(), " "+parser+"(") {
			t.Errorf("no BPF function is called %s, so the switch leaves its programs on", parser)
		}
	}
}
