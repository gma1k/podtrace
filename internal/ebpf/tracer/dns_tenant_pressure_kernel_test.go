//go:build bpf_loadtest && linux

package tracer

import (
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/safeconv"
)

const (
	dnsPayloadCgroupMaxRecords = 256
	dnsInflightPressure        = 3 * dnsInflightBudget
	dnsInflightCgroupFloor     = 256
)

func TestKernelAnswersPastThePayloadBudgetAreParsedInTheKernel(t *testing.T) {
	w := newFSWorker(t, "dns-payload-budget")
	server := serveARecords(t)
	tr := dnsTracer(t, true, w)

	const lookups = 2 * dnsPayloadCgroupMaxRecords
	runInCgroup(t, w.cgroup, "TestKernelHostnameWorker", hostnameWorkerServer+"="+server,
		hostnameWorkerCount+"="+strconv.Itoa(lookups), hostnameWorkerFirst+"=1", hostnameWorkerName+"=budget.test")

	recs := readPayloadRecords(t, tr)
	names, _ := hostnamesByCgroup(t, tr)
	rows, err := tr.DrainKernelMetrics()
	if err != nil {
		t.Fatal(err)
	}
	counts, _, _ := dnsRows(t, rows, w.id)
	if counts["NOERROR"] != lookups {
		t.Errorf("%d lookups counted, want all %d whether or not their payload was shipped", counts["NOERROR"], lookups)
	}
	if len(recs) == 0 || len(recs) >= lookups {
		t.Fatalf("%d payload records for %d answers, want the budget to stop some", len(recs), lookups)
	}
	if len(recs)+names[w.id] != lookups {
		t.Errorf("%d payload records and %d kernel-parsed hostnames, want every one of the %d answers in one or the other",
			len(recs), names[w.id], lookups)
	}
}

func TestKernelUnderNodeWidePressureABusyCgroupYieldsInflightSlots(t *testing.T) {
	quiet := newFSWorker(t, "dns-quiet")
	busy := newFSWorker(t, "dns-busy")
	tr := fsTracer(t, "fentry", quiet, busy)
	if err := tr.SetKernelAggregationMode(kernelagg.ModeBypass); err != nil {
		t.Fatal(err)
	}

	const held = dnsInflightCgroupFloor + 44
	runInCgroup(t, busy.cgroup, "TestKernelDNSSprayWorker", dnsSprayWorkerCount+"="+strconv.Itoa(held), dnsSprayWorkerFirst+"=1")
	total := tr.collection.Maps[dnsInflightTotalMapName]
	if err := total.Put(uint32(0), int32(dnsInflightPressure)); err != nil {
		t.Fatal(err)
	}
	dropsBefore := dnsDropTotal(t, tr)
	runInCgroup(t, busy.cgroup, "TestKernelDNSSprayWorker", dnsSprayWorkerCount+"=10", dnsSprayWorkerFirst+"=1000")
	runInCgroup(t, quiet.cgroup, "TestKernelDNSSprayWorker", dnsSprayWorkerCount+"=5", dnsSprayWorkerFirst+"=2000")

	live := inflightByCgroup(t, tr)
	if live[busy.id] != held {
		t.Errorf("the busy cgroup holds %d queries under pressure, want its %d from before", live[busy.id], held)
	}
	if live[quiet.id] != 5 {
		t.Errorf("the quiet cgroup holds %d queries, want all 5: below its floor it must not yield", live[quiet.id])
	}
	if drops := dnsDropTotal(t, tr) - dropsBefore; drops < 10 {
		t.Errorf("%d drops counted, want the 10 refused queries", drops)
	}

	counts := map[uint64]int32{}
	for cgroup, n := range live {
		counts[cgroup] = safeconv.IntToInt32(n)
	}
	tr.syncDNSInflightCounts(counts)
	var got int32
	if err := total.Lookup(uint32(0), &got); err != nil || got != held+5 {
		t.Errorf("the total after the sweep is %d (%v), want the %d queries really in flight", got, err, held+5)
	}
}

func TestKernelUnderPressureAPodKeepsOnlyItsNewestHostnames(t *testing.T) {
	orig := config.DNSPayloadEnabled
	config.DNSPayloadEnabled = false
	t.Cleanup(func() { config.DNSPayloadEnabled = orig })
	quiet := newFSWorker(t, "hostname-quiet")
	noisy := newFSWorker(t, "hostname-pressure")
	server := serveARecords(t)
	tr := fsTracer(t, "fentry", quiet, noisy)
	if err := tr.SetKernelAggregationMode(kernelagg.ModeBypass); err != nil {
		t.Fatal(err)
	}

	runInCgroup(t, quiet.cgroup, "TestKernelHostnameWorker", hostnameWorkerServer+"="+server,
		hostnameWorkerCount+"=1", hostnameWorkerFirst+"=60000", hostnameWorkerName+"=quiet.test")
	if err := tr.collection.Maps[dnsNamePressureMapName].Put(uint32(0), uint32(1)); err != nil {
		t.Fatal(err)
	}
	const lookups = 3 * dnsResolvedCgroupFloor
	runInCgroup(t, noisy.cgroup, "TestKernelHostnameWorker", hostnameWorkerServer+"="+server,
		hostnameWorkerCount+"="+strconv.Itoa(lookups), hostnameWorkerFirst+"=1", hostnameWorkerName+"=noisy.test")

	counts, names := hostnamesByCgroup(t, tr)
	if counts[noisy.id] != dnsResolvedCgroupFloor {
		t.Errorf("the noisy pod holds %d names under pressure, want its newest %d", counts[noisy.id], dnsResolvedCgroupFloor)
	}
	if names[quiet.id][answeredIP(60000)] != "quiet.test" {
		t.Errorf("the quiet pod's name is %q; a pod below the floor keeps all of its names", names[quiet.id][answeredIP(60000)])
	}
	if _, ok := names[noisy.id][answeredIP(lookups)]; !ok {
		t.Error("the noisy pod's newest name is missing")
	}
}

func TestKernelThePressureFlagFollowsTheCacheOccupancy(t *testing.T) {
	w := newFSWorker(t, "hostname-occupancy")
	tr := fsTracer(t, "fentry", w)
	store := tr.collection.Maps["dns_resolved"]
	flags := tr.collection.Maps[dnsNamePressureMapName]
	fill := store.MaxEntries() * 3 / 4
	value := dnsResolvedValueWithSlot("fill.test", dnsNameNoSlot)
	entries := uint32(0)
	for next := uint32(0); entries < fill && next < 2*store.MaxEntries(); {
		for i := uint32(0); i < fill-entries; i++ {
			var key [16]byte
			binary.NativeEndian.PutUint64(key[0:8], 1)
			binary.NativeEndian.PutUint32(key[8:12], next)
			next++
			if err := store.Put(key[:], value[:]); err != nil {
				t.Fatal(err)
			}
		}
		counted, ok := countMapEntries(store)
		if !ok {
			t.Fatal("the hostname cache could not be counted")
		}
		entries = counted
	}
	if entries < fill {
		t.Fatalf("the hostname cache holds %d of %d entries after the fill", entries, store.MaxEntries())
	}

	tr.refreshDNSNamePressure()
	var flag uint32
	if err := flags.Lookup(uint32(0), &flag); err != nil || flag != 1 {
		t.Fatalf("IPv4 pressure flag = %d (%v) with %d of %d entries", flag, err, entries, store.MaxEntries())
	}
	if err := flags.Lookup(uint32(1), &flag); err != nil || flag != 0 {
		t.Errorf("IPv6 pressure flag = %d (%v) with its cache empty", flag, err)
	}
}
