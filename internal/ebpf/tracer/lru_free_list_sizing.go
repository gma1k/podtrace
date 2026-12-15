package tracer

import (
	"cmp"
	"slices"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/system"
)

const (
	lruStarvationFixedMajor = 6
	lruStarvationFixedMinor = 16
	lruRaiseBudgetBytes     = 64 << 20
	lruEntryOverheadBytes   = 56
)

// lruRaise is one LRU map that raiseLRUMapsForFreeLists can grow.
type lruRaise struct {
	name  string
	from  uint32
	cost  uint64
	entry uint64
}

// raiseLRUMapsForFreeLists grows the LRU maps that are smaller than the free
// nodes the CPUs can keep for themselves.
func raiseLRUMapsForFreeLists(spec *ebpf.CollectionSpec, cpus int, kernel system.KernelVersion) {
	if cpus <= 0 || kernel.AtLeast(lruStarvationFixedMajor, lruStarvationFixedMinor) {
		return
	}
	floor := config.ClampUint32(cpus * lruFreeNodesPerCPU * 2)
	var candidates []lruRaise
	for name, m := range spec.Maps {
		if m.Type != ebpf.LRUHash || m.MaxEntries >= floor {
			continue
		}
		entry := uint64(align8(m.KeySize)+align8(m.ValueSize)) + lruEntryOverheadBytes
		candidates = append(candidates, lruRaise{
			name:  name,
			from:  m.MaxEntries,
			cost:  uint64(floor-m.MaxEntries) * entry,
			entry: entry,
		})
	}
	slices.SortFunc(candidates, func(a, b lruRaise) int {
		return cmp.Or(cmp.Compare(a.cost, b.cost), cmp.Compare(a.name, b.name))
	})
	var spent uint64
	var raised, short []string
	for _, c := range candidates {
		if spent+c.cost > lruRaiseBudgetBytes {
			short = append(short, c.name)
			continue
		}
		spent += c.cost
		spec.Maps[c.name].MaxEntries = floor
		raised = append(raised, c.name)
	}
	if len(raised) > 0 {
		logger.Info("Raised small LRU maps so per-CPU free lists cannot evict live entries",
			zap.Int("cpus", cpus), zap.Uint32("entries", floor), zap.Int("maps", len(raised)),
			zap.Uint64("extraBytes", spent), zap.String("kernel", kernel.String()))
	}
	if len(short) > 0 {
		logger.Warn("Some LRU maps stay smaller than the free nodes this node's CPUs can hold; "+
			"on kernels before 6.16 they can evict live entries under load",
			zap.Int("cpus", cpus), zap.Strings("maps", short))
	}
}

func align8(n uint32) uint32 {
	return (n + 7) &^ 7
}
