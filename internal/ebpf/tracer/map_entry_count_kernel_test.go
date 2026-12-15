//go:build bpf_loadtest && linux

package tracer

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
)

func countTestMap(t *testing.T, spec *ebpf.MapSpec) *ebpf.Map {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	m, err := ebpf.NewMap(spec)
	if err != nil {
		t.Skipf("cannot create a BPF map here (needs CAP_BPF): %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func fillCountTestMap(t *testing.T, m *ebpf.Map, entries uint32, value []byte) {
	t.Helper()
	for i := uint32(0); i < entries; i++ {
		key := make([]byte, m.KeySize())
		binary.NativeEndian.PutUint32(key, i)
		if err := m.Put(key, value); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKernelBatchCountHandlesKeysAndValuesOfDifferentSizes(t *testing.T) {
	m := countTestMap(t, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 72, MaxEntries: 2048})
	fillCountTestMap(t, m, 700, make([]byte, 72))

	count, ok := batchCountMapEntries(m)
	if !ok || count != 700 {
		t.Fatalf("batch count = %d, %v; want 700, true", count, ok)
	}
	count, ok = countMapEntries(m)
	if !ok || count != 700 {
		t.Fatalf("count = %d, %v; want 700, true", count, ok)
	}
}

func TestKernelPerCPUMapsAreCountedKeyByKey(t *testing.T) {
	m := countTestMap(t, &ebpf.MapSpec{Type: ebpf.PerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 64})
	values := make([]uint64, ebpf.MustPossibleCPU())
	for i := uint32(0); i < 10; i++ {
		if err := m.Put(i, values); err != nil {
			t.Fatal(err)
		}
	}

	if _, ok := batchCountMapEntries(m); ok {
		t.Error("a per-CPU map must not be counted with flat batch buffers")
	}
	count, ok := countMapEntries(m)
	if !ok || count != 10 {
		t.Fatalf("count = %d, %v; want 10, true", count, ok)
	}
}

func TestKernelTheKeyWalkStopsAtTheMapCapacity(t *testing.T) {
	m := countTestMap(t, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 8})
	fillCountTestMap(t, m, 8, make([]byte, 4))

	count, ok := walkCountMapEntries(m)
	if !ok || count != 8 {
		t.Fatalf("walk count = %d, %v; want 8, true", count, ok)
	}
}

func TestKernelAMapThatCannotBeReadIsNotCounted(t *testing.T) {
	ring := countTestMap(t, &ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 4096})
	if _, ok := countMapEntries(ring); ok {
		t.Error("a map without keys must report that it could not be counted")
	}

	closed := countTestMap(t, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 8})
	fillCountTestMap(t, closed, 2, make([]byte, 4))
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := countMapEntries(closed); ok {
		t.Error("a closed map must report that it could not be counted")
	}
}

func mapUtilization(t *testing.T, name string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "podtrace_bpf_map_utilization_ratio" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "map" && l.GetValue() == name {
					return m.GetGauge().GetValue()
				}
			}
		}
	}
	return -1
}

func TestKernelMapUtilizationCountsEntriesOfAnyShape(t *testing.T) {
	m := countTestMap(t, &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 40, MaxEntries: 8})
	fillCountTestMap(t, m, 2, make([]byte, 40))
	tr := &Tracer{collection: &ebpf.Collection{Maps: map[string]*ebpf.Map{"socket_conns": m}}}

	tr.pollBPFMapUtilization()

	if got := mapUtilization(t, "socket_conns"); got != 0.25 {
		t.Fatalf("socket_conns utilization = %v, want 0.25", got)
	}
}
