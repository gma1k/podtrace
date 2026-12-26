package stacktrace

import (
	"fmt"
	"strings"
	"testing"
)

const forgedLibrarySource = `
int forged_name(int n) { int s = 0; for (int i = 0; i < n; i++) s += i * 3; return s; }
int forged_other(int n) { return n + 1; }
`

func forgedLibrary(t *testing.T) string {
	t.Helper()
	return compileSharedLibrary(t, forgedLibrarySource, "-Wl,--build-id=0x"+fixtureBuildID, true)
}

func TestAFileCarryingAnotherNamespacesBuildIDDoesNotNameItsFrames(t *testing.T) {
	genuine, forged := buildSharedLibrary(t, fixtureBuildID, true), forgedLibrary(t)
	id, hot := fixtureID(t, fixtureBuildID), functionFileOffset(t, genuine, "podtrace_hot")
	for _, order := range [][]int{{10, 20}, {20, 10}} {
		proc := newFakeProc(t)
		proc.process(10, libraryMapping(forged, "/a/a.so", 1))
		proc.process(20, libraryMapping(genuine, "/usr/lib/libpodtrace.so", 2))
		scopes := map[int]string{10: "attacker", 20: "victim"}
		x := NewBuildIDIndex()
		for _, pid := range order {
			x.Learn(scopes[pid], 0, uint32(pid))
			x.Name(scopes[pid], id, hot)
		}
		if got := x.Name("victim", id, hot); got != "podtrace_hot" {
			t.Errorf("order %v: the victim's frame is named %q", order, got)
		}
		if got := x.Name("attacker", id, hot); got != "forged_name" {
			t.Errorf("order %v: the attacker reads %q, want its own file's symbol", order, got)
		}
		proc.exit(10)
		if got := x.Describe("victim", id, hot); got != "podtrace_hot" {
			t.Errorf("order %v: once the attacker exited the victim's frame is %q", order, got)
		}
		victim, _ := x.files.get("victim", id)
		if victim.name != "libpodtrace.so" {
			t.Errorf("order %v: the victim's file is shown as %q", order, victim.name)
		}
		if got := x.Describe("bystander", id, hot); !strings.HasPrefix(got, "[build-id ") || x.Known("bystander", id) {
			t.Errorf("order %v: a namespace that never mapped the file reads %q", order, got)
		}
	}
}

func TestManyFilesWithOneBuildIDDoNotCrowdOutAnotherNamespacesFile(t *testing.T) {
	genuine, forged := buildSharedLibrary(t, fixtureBuildID, true), forgedLibrary(t)
	id, hot := fixtureID(t, fixtureBuildID), functionFileOffset(t, genuine, "podtrace_hot")
	proc := newFakeProc(t)
	proc.process(20, libraryMapping(genuine, "/usr/lib/libpodtrace.so", 2))
	x := NewBuildIDIndex()
	x.Learn("victim", 0, 20)
	for i := range maxOpenersPerFile + 2 {
		pid := 100 + i
		proc.process(pid, libraryMapping(copyOf(t, forged), "/a/a.so", uint64(pid)))
		x.Learn("attacker", 0, uint32(pid))
	}
	if got := x.Name("victim", id, hot); got != "podtrace_hot" {
		t.Errorf("Name = %q, want podtrace_hot", got)
	}
}

func TestAnyFileOfTheNamespaceStillMappedNamesTheFrame(t *testing.T) {
	first := buildSharedLibrary(t, fixtureBuildID, true)
	second := copyOf(t, first)
	id, hot := fixtureID(t, fixtureBuildID), functionFileOffset(t, first, "podtrace_hot")
	proc := newFakeProc(t)
	proc.process(1, libraryMapping(first, "/usr/lib/l.so", 1))
	proc.process(2, libraryMapping(second, "/usr/lib/l.so", 2))
	x := NewBuildIDIndex()
	x.Learn(testScope, 0, 1)
	x.Learn(testScope, 0, 2)
	proc.exit(1)
	if got := x.Name(testScope, id, hot); got != "podtrace_hot" {
		t.Errorf("Name = %q, want it read from the other replica's copy", got)
	}
}

func TestAReusedPidTeachesTheNamespaceNothing(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	id := fixtureID(t, fixtureBuildID)
	proc := newFakeProc(t)
	proc.process(10, libraryMapping(lib, "/usr/lib/l.so", 1))
	for name, c := range map[string]struct {
		answers []uint64
		learned bool
	}{
		"before reading": {[]uint64{99}, false},
		"while reading":  {[]uint64{7, 99}, false},
		"never":          {[]uint64{7, 7}, true},
	} {
		asked := 0
		swapProcessIdentity(t, func(uint32) (uint64, bool) {
			asked++
			return c.answers[asked-1], true
		}, processStartNS)
		x := NewBuildIDIndex()
		x.Learn(testScope, 7, 10)
		if x.Known(testScope, id) != c.learned || asked != len(c.answers) {
			t.Errorf("pid reused %s: learned %v after %d checks", name, !c.learned, asked)
		}
	}
}

func TestAForgottenFileIsReadAgain(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	id := fixtureID(t, fixtureBuildID)
	proc := newFakeProc(t)
	proc.process(10, libraryMapping(lib, "/usr/lib/l.so", 1))
	x := NewBuildIDIndex()
	x.files = newFairCache[BuildID, *indexedFile](1, 0)
	x.Learn(testScope, 0, 10)
	x.files.put(testScope, BuildID{1}, &indexedFile{}, 1)
	if x.Known(testScope, id) {
		t.Fatal("the file was not displaced")
	}
	x.Learn(testScope, 0, 10)
	if !x.Known(testScope, id) {
		t.Error("a file displaced from the index was never read again")
	}
}

func TestCgroupsAreLookedForTogetherAndLearnedIntoTheirOwnNamespace(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	id := fixtureID(t, fixtureBuildID)
	proc := newFakeProc(t)
	proc.process(10, libraryMapping(lib, "/usr/lib/l.so", 1))
	swapProcessIdentity(t, func(uint32) (uint64, bool) { return 7, true }, processStartNS)
	x := NewBuildIDIndex()
	passes := 0
	x.cgroupPIDs = func(cgroups map[uint64]string) map[uint64][]uint32 {
		passes++
		if len(cgroups) != 3 {
			t.Errorf("looked for %d cgroups at once, want 3", len(cgroups))
		}
		return map[uint64][]uint32{7: {10}}
	}
	wanted := map[uint64]string{7: "a", 8: "b", 9: "c"}
	x.LearnCgroups(wanted)
	x.LearnCgroups(wanted)
	if passes != 1 {
		t.Errorf("/proc was read %d times", passes)
	}
	if !x.Known("a", id) || x.Known("b", id) || x.Known("c", id) {
		t.Error("the file was not learned for the namespace of its cgroup alone")
	}
}

func TestANamespaceFloodingNamesKeepsTheOthers(t *testing.T) {
	x := NewBuildIDIndex()
	x.names = newFairCache[locatedFrame, string](100, 0)
	x.rememberNameLocked("victim", locatedFrame{offset: 1}, "kept")
	for i := range 1000 {
		x.rememberNameLocked("attacker", locatedFrame{offset: uint64(i)}, fmt.Sprint(i))
	}
	if got := x.Describe("victim", BuildID{}, 1); got != "kept" || x.names.entries != 100 {
		t.Errorf("the victim's name is %q among %d", got, x.names.entries)
	}
}
