package stacktrace

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
)

const fixtureBuildID = "aabbccddeeff00112233445566778899aabbccdd"

const libraryFixtureSource = `
int podtrace_hot(int n) { int s = 0; for (int i = 0; i < n; i++) s += i * 3; return s; }
int podtrace_cold(int n) { return n + 1; }
`

func fixtureID(t *testing.T, hexID string) BuildID {
	t.Helper()
	raw, err := hex.DecodeString(hexID)
	if err != nil {
		t.Fatal(err)
	}
	var id BuildID
	copy(id[:], raw)
	return id
}

func buildSharedLibrary(t *testing.T, buildID string, stripped bool) string {
	t.Helper()
	return buildSharedLibraryWith(t, "-Wl,--build-id=0x"+buildID, stripped)
}

func buildSharedLibraryWith(t *testing.T, buildIDFlag string, stripped bool) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		if cc, err = exec.LookPath("gcc"); err != nil {
			t.Skip("no C compiler available")
		}
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "lib.c")
	if err := os.WriteFile(src, []byte(libraryFixtureSource), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "libpodtrace.so")
	args := []string{"-O0", "-shared", "-fPIC", buildIDFlag, "-o", out, src}
	if stripped {
		args = append([]string{"-s"}, args...)
	}
	if o, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Skipf("cannot build the library fixture: %v\n%s", err, o)
	}
	return out
}

func functionFileOffset(t *testing.T, path, name string) uint64 {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		if s.Name != name {
			continue
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && s.Value >= p.Vaddr && s.Value < p.Vaddr+p.Filesz {
				return s.Value - p.Vaddr + p.Off
			}
		}
	}
	t.Fatalf("%s not found in %s", name, path)
	return 0
}

type fakeMapping struct {
	start, end uint64
	inode      uint64
	path       string
	target     string
}

type fakeProc struct {
	t    *testing.T
	base string
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	base := t.TempDir()
	t.Cleanup(pointProcfsAt(t, base))
	return &fakeProc{t: t, base: base}
}

func (p *fakeProc) process(pid int, mappings ...fakeMapping) {
	p.t.Helper()
	dir := filepath.Join(p.base, fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(dir, "map_files"), 0o755); err != nil {
		p.t.Fatal(err)
	}
	var maps strings.Builder
	for _, m := range mappings {
		fmt.Fprintf(&maps, "%012x-%012x r-xp 00000000 fd:01 %d %s\n", m.start, m.end, m.inode, m.path)
		if m.target != "" {
			link := filepath.Join(dir, "map_files", fmt.Sprintf("%x-%x", m.start, m.end))
			if err := os.Symlink(m.target, link); err != nil {
				p.t.Fatal(err)
			}
		}
	}
	maps.WriteString("7ffff7fc1000-7ffff7fc3000 r-xp 00000000 00:00 0 [vdso]\n")
	maps.WriteString("7ffff7fd0000-7ffff7fd1000 rw-p 00000000 fd:01 77 /data/file\n")
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(maps.String()), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *fakeProc) exit(pid int) {
	p.t.Helper()
	if err := os.RemoveAll(filepath.Join(p.base, fmt.Sprint(pid))); err != nil {
		p.t.Fatal(err)
	}
}

func libraryMapping(lib, path string, inode uint64) fakeMapping {
	return fakeMapping{start: 0x7f0000000000, end: 0x7f0000100000, inode: inode, path: path, target: lib}
}

func TestAFrameKeepsItsFunctionNameAfterItsProcessExits(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(10, libraryMapping(lib, "/usr/lib/libpodtrace.so", 500))
	id := fixtureID(t, fixtureBuildID)
	hot := functionFileOffset(t, lib, "podtrace_hot")

	x := NewBuildIDIndex()
	if x.Known(id) {
		t.Fatal("an empty index knows a build ID")
	}
	x.Learn(10)
	if !x.Known(id) {
		t.Fatal("the library mapped by pid 10 was not learned")
	}
	if got := x.Name(id, hot); got != "podtrace_hot" {
		t.Fatalf("Name = %q, want podtrace_hot from the stripped library's dynamic symbols", got)
	}

	proc.exit(10)
	if got := x.Name(id, hot); got != "podtrace_hot" {
		t.Errorf("after the process exited Name = %q, want the name it was given while it lived", got)
	}
	if got := x.Describe(id, hot); got != "podtrace_hot" {
		t.Errorf("Describe = %q, want the remembered name", got)
	}
}

func TestAFrameNeverNamedWhileItsProcessLivedIsShownByFileAndAddress(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(11, libraryMapping(lib, "/usr/lib/libpodtrace.so", 501))
	id := fixtureID(t, fixtureBuildID)
	hot := functionFileOffset(t, lib, "podtrace_hot")

	x := NewBuildIDIndex()
	x.Learn(11)
	proc.exit(11)

	want := fmt.Sprintf("libpodtrace.so+0x%x", fileOffsetToVaddr(x.files[id].segments, hot))
	if got := x.Name(id, hot); got != want {
		t.Errorf("Name = %q, want %q", got, want)
	}
	if got := x.Describe(id, hot); got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
}

func TestAnAddressNoSymbolCoversIsShownByFileAndRemembered(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(12, libraryMapping(lib, "/usr/lib/libpodtrace.so", 502))
	id := fixtureID(t, fixtureBuildID)

	x := NewBuildIDIndex()
	x.Learn(12)
	if got := x.Name(id, 0); got != "libpodtrace.so+0x0" {
		t.Fatalf("Name(offset 0) = %q, want the file and address", got)
	}
	if n, ok := x.names[locatedFrame{id: id, offset: 0}]; !ok || n != "" {
		t.Errorf("remembered %q, %v; want that the symbols had nothing for it", n, ok)
	}
	proc.exit(12)
	if got := x.Name(id, 0); got != "libpodtrace.so+0x0" {
		t.Errorf("after exit Name = %q", got)
	}
}

func TestAnUnknownBuildIDIsShownByIDAndOffset(t *testing.T) {
	x := NewBuildIDIndex()
	id := fixtureID(t, fixtureBuildID)
	for _, got := range []string{x.Name(id, 0x10), x.Describe(id, 0x10)} {
		if got != "[build-id aabbccdd]+0x10" {
			t.Errorf("got %q, want [build-id aabbccdd]+0x10", got)
		}
	}
}

func TestAFileLinkedUnderSeveralNamesIsNamedByTheSmallestWhicheverComesFirst(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	id := fixtureID(t, fixtureBuildID)
	for _, order := range [][]int{{20, 21, 22}, {22, 21, 20}} {
		proc := newFakeProc(t)
		proc.process(20, libraryMapping(lib, "/bin/sh", 600))
		proc.process(21, libraryMapping(lib, "/bin/head", 600))
		proc.process(22, libraryMapping(lib, "/bin/md5sum", 600))
		x := NewBuildIDIndex()
		for _, pid := range order {
			x.Learn(uint32(pid))
		}
		if got := x.Describe(id, 0); got != "head+0x0" {
			t.Errorf("order %v: Describe = %q, want head+0x0", order, got)
		}
	}
}

func TestAFileIsReadOnceAndLaterProcessesOnlyAddWaysToReachIt(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(30, libraryMapping(lib, "/usr/lib/libpodtrace.so", 700))
	proc.process(31, fakeMapping{start: 0x7f0000000000, end: 0x7f0000100000, inode: 700, path: "/usr/lib/libpodtrace.so",
		target: filepath.Join(t.TempDir(), "gone")})
	id := fixtureID(t, fixtureBuildID)
	hot := functionFileOffset(t, lib, "podtrace_hot")

	x := NewBuildIDIndex()
	x.Learn(30)
	x.Learn(31)
	if got := x.files[id].openers; len(got) != 2 || !strings.Contains(got[0], "/31/") {
		t.Fatalf("openers = %v, want pid 31's link first and pid 30's kept", got)
	}
	if got := x.Name(id, hot); got != "podtrace_hot" {
		t.Errorf("Name = %q; an opener that reaches nothing must be skipped for the next", got)
	}
}

func TestAnOpenerThatNowReachesAnotherFileIsNotTrusted(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(40, libraryMapping(lib, "/usr/lib/libpodtrace.so", 800))
	id := fixtureID(t, fixtureBuildID)
	hot := functionFileOffset(t, lib, "podtrace_hot")

	x := NewBuildIDIndex()
	x.Learn(40)
	other := buildSharedLibrary(t, "0102030405060708090a0b0c0d0e0f1011121314", false)
	link := x.files[id].openers[0]
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}

	got := x.Name(id, hot)
	if got == "podtrace_hot" || !strings.HasPrefix(got, "libpodtrace.so+0x") {
		t.Errorf("Name = %q; a link now reaching another inode must not name the frame", got)
	}
	if _, remembered := x.names[locatedFrame{id: id, offset: hot}]; remembered {
		t.Error("a frame no live opener could check was remembered")
	}
}

func TestAFileWithoutABuildIDIsRememberedAsSuchAndNotReread(t *testing.T) {
	plain := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	proc := newFakeProc(t)
	proc.process(50, fakeMapping{start: 0x400000, end: 0x401000, inode: 900, path: "/app/script", target: plain})

	x := NewBuildIDIndex()
	x.Learn(50)
	id, seen := x.inodes[mappedInode{device: "fd:01", inode: 900}]
	if !seen || id != (BuildID{}) || len(x.files) != 0 {
		t.Errorf("inode remembered=%v id=%x files=%d; want a file with no build ID remembered as such", seen, id, len(x.files))
	}
}

func TestOneLearnOpensABoundedNumberOfFiles(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	var mappings []fakeMapping
	for i := 0; i < maxFilesOpenedPerLearn+5; i++ {
		start := 0x7f0000000000 + uint64(i)*0x100000
		mappings = append(mappings, fakeMapping{start: start, end: start + 0x100000, inode: uint64(1000 + i),
			path: fmt.Sprintf("/lib/l%d.so", i), target: lib})
	}
	proc.process(60, mappings...)

	x := NewBuildIDIndex()
	x.Learn(60)
	if got := len(x.inodes); got != maxFilesOpenedPerLearn {
		t.Errorf("read %d files in one learn, want at most %d", got, maxFilesOpenedPerLearn)
	}
	x.Learn(60)
	if got := len(x.inodes); got != maxFilesOpenedPerLearn+5 {
		t.Errorf("the next learn read up to %d files, want the rest", got)
	}
}

func TestOneLearnReadsABoundedNumberOfMappings(t *testing.T) {
	proc := newFakeProc(t)
	var mappings []fakeMapping
	for i := 0; i < maxMappingsPerLearn+10; i++ {
		start := 0x10000000 + uint64(i)*0x1000
		mappings = append(mappings, fakeMapping{start: start, end: start + 0x1000, inode: uint64(5000 + i), path: "/lib/x.so"})
	}
	proc.process(61, mappings...)
	x := NewBuildIDIndex()
	x.Learn(61)
	if got := len(x.inodes); got != maxFilesOpenedPerLearn {
		t.Errorf("remembered %d inodes, want the opened ones only", got)
	}
}

func TestACgroupIsScannedAtMostOncePerInterval(t *testing.T) {
	newFakeProc(t)
	x := NewBuildIDIndex()
	now := time.Unix(1000, 0)
	x.now = func() time.Time { return now }
	scans := map[uint64]int{}
	x.cgroupPIDs = func(id uint64) []uint32 {
		scans[id]++
		return []uint32{99}
	}

	x.LearnCgroup(7)
	x.LearnCgroup(7)
	x.LearnCgroup(8)
	now = now.Add(cgroupScanInterval)
	x.LearnCgroup(7)
	if scans[7] != 2 || scans[8] != 1 {
		t.Errorf("scans = %v, want cgroup 7 twice (once per interval) and 8 once", scans)
	}
}

func TestTheScannedCgroupsAreBounded(t *testing.T) {
	x := NewBuildIDIndex()
	x.cgroupPIDs = func(uint64) []uint32 { return nil }
	for i := 0; i <= maxScannedCgroups; i++ {
		x.LearnCgroup(uint64(i))
	}
	if got := len(x.scanned); got > maxScannedCgroups {
		t.Errorf("remembered %d cgroups, want at most %d", got, maxScannedCgroups)
	}
}

func TestFilesInUseSurviveAGenerationAndIdleOnesDoNot(t *testing.T) {
	x := NewBuildIDIndex()
	id := func(i int) BuildID {
		var b BuildID
		binary.LittleEndian.PutUint32(b[:], uint32(i+1))
		return b
	}
	x.mu.Lock()
	for i := 0; i < maxIndexedFiles; i++ {
		x.addFileLocked(id(i), &indexedFile{name: "f"})
	}
	x.addFileLocked(id(maxIndexedFiles), &indexedFile{name: "f"})
	x.mu.Unlock()
	if !x.Known(id(0)) {
		t.Fatal("a file one generation old was forgotten")
	}
	x.mu.Lock()
	for i := 0; i < maxIndexedFiles; i++ {
		x.addFileLocked(id(maxIndexedFiles+1+i), &indexedFile{name: "f"})
	}
	x.mu.Unlock()
	if !x.Known(id(0)) {
		t.Error("a file used in the last generation was forgotten")
	}
	if x.Known(id(1)) {
		t.Error("a file unused for two generations is still held")
	}
}

func TestRememberedNamesAreBoundedByCountAndBytes(t *testing.T) {
	x := NewBuildIDIndex()
	x.mu.Lock()
	for i := 0; i < maxNamedFrames; i++ {
		x.rememberNameLocked(locatedFrame{offset: uint64(i)}, "f")
	}
	x.rememberNameLocked(locatedFrame{offset: maxNamedFrames}, "f")
	if len(x.names) != 1 || len(x.oldNames) != maxNamedFrames {
		t.Errorf("names %d old %d, want a new generation at the count bound", len(x.names), len(x.oldNames))
	}
	if n, ok := x.nameLocked(locatedFrame{offset: 0}); !ok || n != "f" {
		t.Error("a name one generation old was forgotten")
	}
	if _, stillOld := x.oldNames[locatedFrame{offset: 0}]; stillOld {
		t.Error("a name in use was not promoted")
	}

	long := strings.Repeat("n", MaxFrameNameBytes)
	x.names, x.oldNames, x.nameBytes = map[locatedFrame]string{}, map[locatedFrame]string{}, 0
	for i := 0; x.nameBytes+len(long)+namedFrameOverhead <= maxNamedFrameBytes; i++ {
		x.rememberNameLocked(locatedFrame{offset: uint64(i)}, long)
	}
	held := len(x.names)
	x.rememberNameLocked(locatedFrame{offset: 1 << 40}, long)
	x.mu.Unlock()
	if len(x.names) != 1 || len(x.oldNames) != held {
		t.Errorf("names %d old %d, want a new generation at the byte bound", len(x.names), len(x.oldNames))
	}
}

func TestRememberedInodesAreBounded(t *testing.T) {
	x := NewBuildIDIndex()
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := 0; i <= maxIndexedInodes; i++ {
		x.rememberInodeLocked(mappedInode{inode: uint64(i)}, BuildID{})
	}
	if got := len(x.inodes); got > maxIndexedInodes {
		t.Errorf("remembered %d inodes, want at most %d", got, maxIndexedInodes)
	}
}

func TestOpenersPerFileAreBoundedAndMostRecentFirst(t *testing.T) {
	f := &indexedFile{}
	for i := 0; i < maxOpenersPerFile+2; i++ {
		f.addOpener(fmt.Sprint(i))
	}
	f.addOpener("3")
	if len(f.openers) != maxOpenersPerFile || f.openers[0] != "3" || f.openers[1] != "5" {
		t.Errorf("openers = %v, want %d, the reused one first", f.openers, maxOpenersPerFile)
	}
}

func TestTheBuildIDOfARealLibraryIsTheOneTheLinkerWrote(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	f, err := elf.Open(lib)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if id, ok := elfBuildID(f); !ok || id != fixtureID(t, fixtureBuildID) {
		t.Errorf("elfBuildID = %x, %v", id, ok)
	}
}

func note(name string, typ uint32, desc []byte) []byte {
	le := binary.LittleEndian
	n := append([]byte(name), make([]byte, (4-len(name)%4)%4)...)
	d := append(append([]byte(nil), desc...), make([]byte, (4-len(desc)%4)%4)...)
	out := make([]byte, 12)
	le.PutUint32(out[0:], uint32(len(name)))
	le.PutUint32(out[4:], uint32(len(desc)))
	le.PutUint32(out[8:], typ)
	return append(append(out, n...), d...)
}

func TestTheBuildIDIsFoundAmongOtherNotesAndSizedLikeTheKernels(t *testing.T) {
	le := binary.LittleEndian
	long := make([]byte, 32)
	for i := range long {
		long[i] = byte(i + 1)
	}
	short := []byte{9, 8, 7, 6, 5, 4, 3, 2}

	abi := note("GNU\x00", 1, []byte{0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0})
	if id, ok := buildIDInNotes(append(abi, note("GNU\x00", noteTypeGNUBuildID, long)...), le); !ok || id[0] != 1 || id[19] != 20 {
		t.Errorf("long build ID = %x, %v; want its first 20 bytes", id, ok)
	}
	if id, ok := buildIDInNotes(note("GNU\x00", noteTypeGNUBuildID, short), le); !ok || id[7] != 2 || id[8] != 0 {
		t.Errorf("short build ID = %x, %v; want it zero-padded", id, ok)
	}
	if _, ok := buildIDInNotes(note("Go\x00\x00", noteTypeGNUBuildID, short), le); ok {
		t.Error("a build ID note of another owner was taken")
	}
	if _, ok := buildIDInNotes(note("GNU\x00", noteTypeGNUBuildID, nil), le); ok {
		t.Error("an empty build ID was taken")
	}
	truncated := note("GNU\x00", noteTypeGNUBuildID, long)[:20]
	if _, ok := buildIDInNotes(truncated, le); ok {
		t.Error("a note cut short was read past its end")
	}
	if _, ok := buildIDInNotes(abi, le); ok {
		t.Error("found a build ID in notes that have none")
	}
}

func TestTheLiveProcessesOfACgroupAreFoundOldestFirst(t *testing.T) {
	proc := newFakeProc(t)
	cgroups := t.TempDir()
	original := config.CgroupBasePath
	config.SetCgroupBasePath(cgroups)
	t.Cleanup(func() { config.SetCgroupBasePath(original) })
	for _, dir := range []string{"kubepods/a", "kubepods/b"} {
		if err := os.MkdirAll(filepath.Join(cgroups, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(cgroups, "kubepods/a"), &st); err != nil {
		t.Fatal(err)
	}
	for pid, cg := range map[int]string{7: "/kubepods/a", 3: "/kubepods/a", 5: "/kubepods/b"} {
		proc.process(pid)
		if err := os.WriteFile(filepath.Join(proc.base, fmt.Sprint(pid), "cgroup"), []byte("0::"+cg+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proc.base, "self-ish"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	got := processesInCgroup(st.Ino)
	if len(got) != 2 || got[0] != 3 || got[1] != 7 {
		t.Errorf("processesInCgroup = %v, want [3 7]", got)
	}
}

func TestACgroupScanStopsAtItsProcessBound(t *testing.T) {
	proc := newFakeProc(t)
	cgroups := t.TempDir()
	original := config.CgroupBasePath
	config.SetCgroupBasePath(cgroups)
	t.Cleanup(func() { config.SetCgroupBasePath(original) })
	if err := os.MkdirAll(filepath.Join(cgroups, "busy"), 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(cgroups, "busy"), &st); err != nil {
		t.Fatal(err)
	}
	for pid := 100; pid < 100+maxCgroupScanPIDs+5; pid++ {
		proc.process(pid)
		if err := os.WriteFile(filepath.Join(proc.base, fmt.Sprint(pid), "cgroup"), []byte("0::/busy\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := processesInCgroup(st.Ino); len(got) != maxCgroupScanPIDs {
		t.Errorf("found %d processes, want the bound %d", len(got), maxCgroupScanPIDs)
	}
}

func TestACgroupScanWithoutAProcDirectoryFindsNothing(t *testing.T) {
	t.Cleanup(pointProcfsAt(t, filepath.Join(t.TempDir(), "missing")))
	if got := processesInCgroup(1); got != nil {
		t.Errorf("processesInCgroup = %v, want nil", got)
	}
}

func TestLearningACgroupReadsItsProcesses(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	proc := newFakeProc(t)
	proc.process(70, libraryMapping(lib, "/usr/lib/libpodtrace.so", 1100))
	x := NewBuildIDIndex()
	x.cgroupPIDs = func(uint64) []uint32 { return []uint32{70} }
	x.LearnCgroup(1)
	if !x.Known(fixtureID(t, fixtureBuildID)) {
		t.Error("the cgroup's process was not learned from")
	}
}

func TestAnELFThatCannotBeParsedIsNotIndexed(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.so")
	if err := os.WriteFile(bad, []byte("\x7fELF\x02\x01\x01garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := readIndexedFile(bad, "/lib/bad.so"); ok {
		t.Error("an unparseable file was indexed")
	}
	if _, _, ok := readIndexedFile(filepath.Join(t.TempDir(), "missing"), "/lib/missing.so"); ok {
		t.Error("a missing file was indexed")
	}
}

func TestAnOffsetNoSegmentCoversIsKept(t *testing.T) {
	segs := []loadSegment{{off: 0x1000, vaddr: 0x401000, filesz: 0x2000}}
	if got := fileOffsetToVaddr(segs, 0x1800); got != 0x401800 {
		t.Errorf("covered offset = %#x", got)
	}
	if got := fileOffsetToVaddr(segs, 0x9000); got != 0x9000 {
		t.Errorf("uncovered offset = %#x, want it unchanged", got)
	}
}

func TestALibraryLinkedWithoutABuildIDIsNotIndexed(t *testing.T) {
	lib := buildSharedLibraryWith(t, "-Wl,--build-id=none", true)
	if _, _, ok := readIndexedFile(lib, "/lib/libnone.so"); ok {
		t.Error("a library with no build ID was indexed")
	}
}

func TestARememberedFrameWhoseFileWasForgottenIsShownByBuildID(t *testing.T) {
	x := NewBuildIDIndex()
	id := fixtureID(t, fixtureBuildID)
	x.mu.Lock()
	x.rememberNameLocked(locatedFrame{id: id, offset: 0x10}, "")
	x.mu.Unlock()
	if got := x.Describe(id, 0x10); got != "[build-id aabbccdd]+0x10" {
		t.Errorf("Describe = %q", got)
	}
	if got := x.Name(id, 0x10); got != "[build-id aabbccdd]+0x10" {
		t.Errorf("Name = %q", got)
	}
}
