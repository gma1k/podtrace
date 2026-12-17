package tracer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func stubProcCgroup(t *testing.T, cgroupOf map[uint32]uint64) {
	t.Helper()
	orig := procCgroupID
	procCgroupID = func(pid uint32) (uint64, bool) {
		id, ok := cgroupOf[pid]
		return id, ok
	}
	t.Cleanup(func() { procCgroupID = orig })
}

func TestAnExitedPidIsNotNamedWithAnotherCgroupsProcess(t *testing.T) {
	tr, base := nameTestTracer(t)
	fakeProcess(t, base, 4242, "tenant-a-worker", 100)
	if got := tr.getProcessNameInCgroup(4242, 7); got != "tenant-a-worker" {
		t.Fatalf("first name = %q", got)
	}
	if err := os.RemoveAll(filepath.Join(base, "4242")); err != nil {
		t.Fatal(err)
	}
	if got := tr.getProcessNameInCgroup(4242, 8); got != "" {
		t.Errorf("an event of cgroup 8 was named %q, the process cgroup 7 ran under that pid", got)
	}
	if got := tr.getProcessNameInCgroup(4242, 7); got != "tenant-a-worker" {
		t.Errorf("an event of the cgroup the name was cached for got %q", got)
	}
	if got := tr.getProcessNameQuick(4242); got != "tenant-a-worker" {
		t.Errorf("a lookup that asks for no cgroup got %q", got)
	}
}

func TestATransientCommIsNotReadFromAPidAnotherCgroupNowHolds(t *testing.T) {
	withProcComm(t, "4321", "other-pod-api")
	stubProcCgroup(t, map[uint32]uint64{4321: 900})
	ch := make(chan *events.Event, 1)
	dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: events.EventTCPSend, PID: 4321, CgroupID: 111, ProcessName: "1"}, ch)
	if e := receive(ch); e == nil || e.ProcessName != "runc-bootstrap[1]" {
		t.Errorf("got %+v, want runc-bootstrap[1]: the pid now belongs to another cgroup", e)
	}
}

func TestATransientCommIsReadWhenThePidIsStillInTheEventsCgroup(t *testing.T) {
	withProcComm(t, "4321", "nginx")
	stubProcCgroup(t, map[uint32]uint64{4321: 111})
	ch := make(chan *events.Event, 1)
	dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: events.EventTCPSend, PID: 4321, CgroupID: 111, ProcessName: "1"}, ch)
	if e := receive(ch); e == nil || e.ProcessName != "nginx" {
		t.Errorf("got %+v, want nginx", e)
	}
}

func TestATransientCommIsNotReadWhenThePidsCgroupIsUnknown(t *testing.T) {
	withProcComm(t, "4321", "nginx")
	stubProcCgroup(t, map[uint32]uint64{})
	ch := make(chan *events.Event, 1)
	dispatchInto(context.Background(), newDispatchTestTracer(), &events.Event{Type: events.EventTCPSend, PID: 4321, CgroupID: 111, ProcessName: "1"}, ch)
	if e := receive(ch); e == nil || e.ProcessName != "runc-bootstrap[1]" {
		t.Errorf("got %+v, want runc-bootstrap[1] when the pid's cgroup cannot be read", e)
	}
}
