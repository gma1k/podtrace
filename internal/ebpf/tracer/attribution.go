package tracer

import (
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/metricsexporter"
	"github.com/gma1k/podtrace/internal/proccgroup"
)

// Attribution sources reported to podtrace_attribution_total.
const (
	attributionSourceEventComm    = "event_comm"
	attributionSourceCorrelator   = "correlator"
	attributionSourceProcFallback = "proc_fallback"
	attributionSourceNone         = "none"
)

// attributeProcessName fills event.ProcessName for events that arrived
// without a kernel-captured comm, the cgroup_skb producers (DNS, QUIC),
// which cannot call bpf_get_current_comm — and reports where the name
// came from.
func (t *Tracer) attributeProcessName(event *events.Event) string {
	if event.ProcessName != "" {
		return attributionSourceEventComm
	}
	if !t.attributionCorrelatorDisabled {
		name, ok, reuseSuspected := t.attributionTable.Lookup(event.PID, event.CgroupID)
		if ok {
			event.ProcessName = name
			return attributionSourceCorrelator
		}
		if reuseSuspected {
			metricsexporter.RecordAttributionPidReuseSuspected()
		}
	}
	if !pidInEventCgroup(event) {
		return attributionSourceNone
	}
	event.ProcessName = t.getProcessNameInCgroup(event.PID, event.CgroupID)
	if event.ProcessName != "" {
		return attributionSourceProcFallback
	}
	return attributionSourceNone
}

// pidInEventCgroup reports whether the event's pid may name it.
func pidInEventCgroup(event *events.Event) bool {
	if event.CgroupID == 0 {
		return true
	}
	cgroupID, ok := procCgroupID(event.PID)
	return !ok || cgroupID == event.CgroupID
}

// pidStillInEventCgroup reports whether the event's pid is in the event's
// cgroup now, refusing a pid whose cgroup cannot be read: what it names would
// be read from a process that may not be the one that emitted the event.
func pidStillInEventCgroup(event *events.Event) bool {
	if event.CgroupID == 0 {
		return true
	}
	cgroupID, ok := procCgroupID(event.PID)
	return ok && cgroupID == event.CgroupID
}

// procCgroupID resolves a pid's cgroup v2 id from /proc/<pid>/cgroup;
// replaceable so tests need no real processes.
var procCgroupID = func(pid uint32) (uint64, bool) {
	return proccgroup.IDWithin(pid, cgroupNamespaceRoot)
}

// hostCgroupPath turns a cgroup path as /proc/<pid>/cgroup shows it into
// one under the host's cgroup root.
func hostCgroupPath(path string) (string, bool) {
	return proccgroup.HostPath(path, cgroupNamespaceRoot)
}

// cgroupNamespaceRoot is where this process's cgroup namespace root sits in
// the host hierarchy; replaceable so tests need no real hierarchy.
var cgroupNamespaceRoot = proccgroup.NamespaceRoot

// recordAttributionOutcome feeds the attribution table and the metrics
// from one dispatched event.
func (t *Tracer) recordAttributionOutcome(event *events.Event, source string) {
	if source == attributionSourceEventComm && event.ProcessName != "" {
		t.attributionTable.Record(event.PID, event.CgroupID, event.ProcessName)
	}
	metricsexporter.RecordAttribution(source, attributionEventKind(event.Type))
}

// attributionEventKind buckets event types for the attribution metric:
// dns and quic are the cgroup_skb-sourced kinds the attribution work
// targets, everything else is the baseline.
func attributionEventKind(t events.EventType) string {
	switch t {
	case events.EventDNS, events.EventDNSQuery:
		return "dns"
	case events.EventHTTP3:
		return "quic"
	default:
		return "other"
	}
}
