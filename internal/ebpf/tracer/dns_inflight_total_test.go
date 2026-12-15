package tracer

import (
	"math"
	"testing"

	"github.com/cilium/ebpf"
)

type fakeInflightTotal struct {
	puts map[uint32]int32
}

func (f *fakeInflightTotal) Put(key, value any) error {
	f.puts[key.(uint32)] = value.(int32)
	return nil
}

func (f *fakeInflightTotal) Delete(any) error { return ebpf.ErrKeyNotExist }

func TestTheSweepRewritesTheNodeWideInflightTotal(t *testing.T) {
	m := &fakeInflightTotal{puts: map[uint32]int32{}}
	writeDNSInflightTotal(m, map[uint64]int32{1: 12, 2: -3, 3: 0, 4: 30})
	if got, ok := m.puts[0]; !ok || got != 42 {
		t.Errorf("total = %d (%v), want 42 from the positive counts", got, ok)
	}
}

func TestTheNodeWideInflightTotalIsClamped(t *testing.T) {
	m := &fakeInflightTotal{puts: map[uint32]int32{}}
	writeDNSInflightTotal(m, map[uint64]int32{1: math.MaxInt32, 2: math.MaxInt32})
	if got := m.puts[0]; got != math.MaxInt32 {
		t.Errorf("total = %d, want it clamped to %d", got, int32(math.MaxInt32))
	}
}
