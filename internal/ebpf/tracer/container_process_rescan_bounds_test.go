package tracer

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
)

func processesOf(exe exeKey, first, count uint32) map[uint32]processIdentity {
	idents := map[uint32]processIdentity{}
	for i := uint32(0); i < count; i++ {
		idents[first+i] = processIdentity{uint64(first + i), exe}
	}
	return idents
}

func (w *rescanWorld) linkedScoped() int {
	n := 0
	for _, sp := range w.set().scoped {
		if len(sp.links) > 0 {
			n++
		}
	}
	return n
}

func (w *rescanWorld) siblingContainer(id string, pid uint32) string {
	w.t.Helper()
	dir := filepath.Join(filepath.Dir(w.cgroupDir), id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprintf("%d\n", pid)), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return dir
}

func TestABinaryWithoutScopedProbesIsJudgedOnceNotPerProcess(t *testing.T) {
	w := newRescanWorld(t, processesOf(executableNo(1), 10, 50))
	w.unscoped[executableNo(1)] = true
	w.target()
	w.tr.rescanContainerProcesses()

	verdicts := 0
	for _, n := range w.verdicts {
		verdicts += n
	}
	if verdicts != 1 {
		t.Errorf("the binary was judged %d times for 49 more processes, want once", verdicts)
	}
	if len(w.scoped) != 0 {
		t.Errorf("process-scoped probes attached for %d processes of a binary that needs none", len(w.scoped))
	}
	if got := len(w.set().scoped); got != 49 {
		t.Errorf("%d processes recorded, want all 49 so later rescans skip them", got)
	}
}

func TestScopedProbesStopAtTheBoundAndResumeWhenAProcessExits(t *testing.T) {
	idents := processesOf(executableNo(1), 10, maxScopedProcessesPerContainer+6)
	w := newRescanWorld(t, idents)
	w.target()

	if got := w.linkedScoped(); got != maxScopedProcessesPerContainer {
		t.Fatalf("%d processes hold process-scoped probes, want the bound of %d", got, maxScopedProcessesPerContainer)
	}
	if !w.set().scopedCapWarned {
		t.Error("processes waiting past the bound were not reported")
	}
	waiting := uint32(10 + maxScopedProcessesPerContainer + 5)
	if len(w.scoped[waiting]) != 0 {
		t.Fatal("the last process attached past the bound")
	}

	w.tr.rescanContainerProcesses()
	if got := w.linkedScoped(); got != maxScopedProcessesPerContainer {
		t.Fatalf("a rescan with nothing changed left %d processes linked", got)
	}

	delete(idents, 11)
	delete(idents, 12)
	w.setProcesses(idents)
	w.tr.rescanContainerProcesses()
	if got := w.linkedScoped(); got != maxScopedProcessesPerContainer {
		t.Errorf("%d processes linked after two exited, want the freed room used", got)
	}
	if w.scoped.closes(11) != 1 || w.scoped.closes(12) != 1 {
		t.Error("the exited processes' links were not closed")
	}

	for pid := uint32(13); pid < 13+10; pid++ {
		delete(idents, pid)
	}
	w.setProcesses(idents)
	w.tr.rescanContainerProcesses()
	if w.set().scopedCapWarned {
		t.Error("the report stayed on after every waiting process got its probes")
	}
	if len(w.scoped[waiting]) != 1 {
		t.Error("the last waiting process never got its probes")
	}
}

func TestAProcessWhoseAttachYieldsNothingTakesNoRoom(t *testing.T) {
	w := newRescanWorld(t, processesOf(executableNo(1), 10, 3))
	attachProcessScopedProbes = func(_ *ebpf.Collection, _ uint32) []link.Link { return nil }
	w.target()
	if got := len(w.set().scoped); got != 2 {
		t.Fatalf("%d processes recorded, want both siblings", got)
	}
	if got := w.linkedScoped(); got != 0 {
		t.Errorf("%d processes count against the bound without holding a link", got)
	}
}

func TestAProcessThatExecsWhileItsBinaryIsJudgedIsLeftForTheNextRescan(t *testing.T) {
	w := newRescanWorld(t, processesOf(executableNo(1), 10, 1))
	w.target()
	w.idents[11] = processIdentity{110, executableNo(1)}
	w.setProcesses(w.idents)
	w.onVerdict = func(pid uint32) {
		w.idents[pid] = processIdentity{110, executableNo(2)}
	}
	w.tr.rescanContainerProcesses()
	if _, known := w.set().scopedNeed[executableNo(1)]; known {
		t.Error("a verdict read through a process that exec'd was kept for the old binary")
	}
	if _, ok := w.set().scoped[11]; ok || len(w.scoped[11]) != 0 {
		t.Error("the process was attached as the binary it left")
	}
	w.onVerdict = nil
	w.idents[11] = processIdentity{110, executableNo(1)}
	w.tr.rescanContainerProcesses()
	if len(w.scoped[11]) != 1 {
		t.Error("the process was not attached on the next rescan")
	}
}

func TestARescanLetsATargetChangeInBetweenContainers(t *testing.T) {
	const firstID = "0000000000000000000000000000000000000000000000000000000000000000"
	const secondID = "1111111111111111111111111111111111111111111111111111111111111111"
	w := newRescanWorld(t, processesOf(executableNo(1), 10, 2))
	firstDir := w.siblingContainer(firstID, 900)
	secondDir := w.siblingContainer(secondID, 950)
	w.tr.setCgroupPaths([]string{w.cgroupDir, firstDir, secondDir})
	w.idents[900] = processIdentity{900, executableNo(5)}
	w.idents[950] = processIdentity{950, executableNo(6)}
	if err := w.tr.SetContainerTargets([]ContainerProbeTarget{{ID: rescanContainerID}, {ID: firstID}, {ID: secondID}}); err != nil {
		t.Fatal(err)
	}

	var changed atomic.Bool
	started, changedBeforeLast := false, false
	orig := readProcessIdentity
	readProcessIdentity = func(pid uint32) (processIdentity, bool) {
		switch {
		case pid == 900 && !started:
			started = true
			go func() {
				w.tr.containerAttachMu.Lock()
				changed.Store(true)
				w.tr.containerAttachMu.Unlock()
			}()
			time.Sleep(20 * time.Millisecond)
		case pid == 950:
			time.Sleep(20 * time.Millisecond)
		case pid == 10:
			changedBeforeLast = changed.Load()
		}
		return orig(pid)
	}
	w.tr.rescanContainerProcesses()

	if !started {
		t.Fatal("the first container was not rescanned")
	}
	if !changedBeforeLast {
		t.Error("a target change waited for the whole pass instead of one container")
	}
}

func TestEnablingAGroupHoldsOffContainerAttachesUntilItsReattachIsDone(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}, collection: &ebpf.Collection{}}
	tr.containerUprobes = map[string]*containerUprobeSet{"containeraaaa": newContainerUprobeSet([]uint32{1})}
	tr.attachContainerGroupFn = func(probes.ProbeGroup, string, []uint32) []link.Link { return []link.Link{&fakeLink{}} }
	tr.DisableProbeGroup(probes.GroupUSDT)
	tr.intentionallyDisabled = map[probes.ProbeGroup]struct{}{probes.GroupUSDT: {}}

	tr.containerAttachMu.Lock()
	done := make(chan error, 1)
	go func() { done <- tr.EnableProbeGroup(probes.GroupUSDT) }()
	time.Sleep(100 * time.Millisecond)
	tr.probeGroupsMu.Lock()
	_, stillDisabled := tr.intentionallyDisabled[probes.GroupUSDT]
	tr.probeGroupsMu.Unlock()
	tr.containerAttachMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !stillDisabled {
		t.Error("the group was marked enabled while a container attach held the lock; that attach would leave the reattach skipping the container")
	}
	if len(tr.containerUprobes["containeraaaa"].links[probes.GroupUSDT]) != 1 {
		t.Error("the container did not get the group back")
	}
}
