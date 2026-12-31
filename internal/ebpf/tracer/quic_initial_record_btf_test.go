package tracer

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/gma1k/podtrace/internal/ebpf/bpftest"
)

func TestQUICInitialRecordMatchesTheCompiledObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(compiledObjectPath(t))
	if err != nil {
		bpftest.SkipUnlessRequired(t, "BPF object not built: %v", err)
	}
	var st *btf.Struct
	if err := spec.Types.TypeByName("quic_initial_record", &st); err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{
		"timestamp": 0, "cgroup_id": 8, "pid": 16, "family": 20, "egress": 21, "dport": 22,
		"daddr6": 24, "pktlen": 40, "lport": 42, "comm": 44, "pkt": quicInitialRecordHeader,
	}
	for _, m := range st.Members {
		off, ok := want[m.Name]
		if !ok {
			t.Errorf("C field %s is not read by quicInitialEvent", m.Name)
			continue
		}
		if m.Offset.Bytes() != off {
			t.Errorf("%s: C offset %d, quicInitialEvent reads %d", m.Name, m.Offset.Bytes(), off)
		}
	}
}
