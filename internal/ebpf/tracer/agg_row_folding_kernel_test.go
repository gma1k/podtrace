//go:build bpf_loadtest && linux

package tracer

import (
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

func TestKernelAFoldedRowKeepsItsCountInTheTopBucketOfItsPowerOfTwo(t *testing.T) {
	w := newFSWorker(t, "agg-coarse")
	tr := aggBudgetTracer(t, 2, w)

	runInCgroup(t, w.cgroup, "TestKernelAggBudgetWorker", aggBudgetWorkerEnv+"=1")
	rows, err := tr.DrainKernelMetrics()
	if err != nil {
		t.Fatal(err)
	}
	var folded, total uint64
	for _, r := range rows {
		if r.Key.CgroupID != w.id || events.EventType(r.Key.EventType) != events.EventUDPSend {
			continue
		}
		total += r.Value.Count
		if fmt.Sprintf("%s:%d", r.Key.PeerIP(), r.Key.PeerPort) != ":0" {
			continue
		}
		folded += r.Value.Count
		if r.Key.Bucket != kernelagg.BucketNone && r.Key.Bucket%(1<<kernelagg.Schema) != (1<<kernelagg.Schema)-1 {
			t.Errorf("a folded row sits in bucket %d, want the top bucket of its power of two", r.Key.Bucket)
		}
	}
	if total != aggBudgetPeers || folded != aggBudgetPeers-2 {
		t.Fatalf("%d sends counted, %d folded; want all %d counted and %d folded", total, folded, aggBudgetPeers, aggBudgetPeers-2)
	}
}

func TestKernelUnderNodeWidePressureACgroupPastItsFloorIsFolded(t *testing.T) {
	w := newFSWorker(t, "agg-pressure")
	tr := aggBudgetTracer(t, 4096, w)
	if err := kernelagg.SetRowPressure(tr.collection.Maps[kernelagg.ConfigMapName], 1, 1); err != nil {
		t.Fatal(err)
	}

	runInCgroup(t, w.cgroup, "TestKernelAggBudgetWorker", aggBudgetWorkerEnv+"=1")
	peers, total := udpSendPeers(t, tr, w.id)
	named := 0
	for peer := range peers {
		if peer != ":0" {
			named++
		}
	}
	if total != aggBudgetPeers || named != 1 || peers[":0"] != aggBudgetPeers-1 {
		t.Fatalf("peers %v (total %d): under pressure the cgroup keeps its first row and folds the rest", peers, total)
	}
}

func TestKernelTheNodeWidePressureIsSetFromTheMapSize(t *testing.T) {
	w := newFSWorker(t, "agg-pressure-config")
	tr := aggBudgetTracer(t, 4096, w)
	var cfg kernelagg.Config
	if err := tr.collection.Maps[kernelagg.ConfigMapName].Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	capacity := tr.collection.Maps[kernelagg.MapName].MaxEntries()
	pressure, floor := kernelagg.RowPressureFor(capacity, 4096)
	if cfg.RowsPressure != pressure || cfg.CgroupRowFloor != floor {
		t.Errorf("config %+v, want pressure %d and floor %d for a map of %d rows", cfg, pressure, floor, capacity)
	}
}
