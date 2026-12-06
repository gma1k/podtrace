package stacktrace

import (
	"context"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func processMappingLibrary(t *testing.T, pid int, lib string, linkLibrary bool) uint64 {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	proc := newFakeProc(t)
	target := ""
	if linkLibrary {
		target = lib
	}
	proc.process(pid, fakeMapping{start: 0x7f0000000000, end: 0x7f0000100000, inode: 300, path: "/usr/lib/libpodtrace.so", target: target})
	if err := os.Symlink(exe, filepath.Join(proc.base, fmt.Sprint(pid), "exe")); err != nil {
		t.Fatal(err)
	}
	return 0x7f0000000000
}

func TestALibraryFrameIsNamedFromTheLibrarysOwnSymbols(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	base := processMappingLibrary(t, 96, lib, true)
	hot := functionFileOffset(t, lib, "podtrace_hot")

	r := &stackResolver{cache: map[string]string{}}
	if got := r.resolve(context.Background(), 96, base+hot); got != "podtrace_hot" {
		t.Errorf("resolve = %q, want podtrace_hot from the library's exported symbols", got)
	}
}

func TestALibraryFrameWithoutASymbolIsShownByItsAddressInTheFile(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	base := processMappingLibrary(t, 97, lib, false)

	r := &stackResolver{cache: map[string]string{}}
	if got := r.resolve(context.Background(), 97, base+0x40); got != "libpodtrace.so+0x40" {
		t.Errorf("resolve = %q, want libpodtrace.so+0x40, the same in every process", got)
	}
}

func TestAVdsoFrameIsShownByItsOffsetInTheVdso(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	processMappingLibrary(t, 98, lib, false)

	r := &stackResolver{cache: map[string]string{}}
	if got := r.resolve(context.Background(), 98, 0x7ffff7fc1010); got != "[vdso]+0x10" {
		t.Errorf("resolve = %q, want [vdso]+0x10", got)
	}
}

func TestAnExecutableFrameWithoutASymbolIsShownByItsAddressInTheExecutable(t *testing.T) {
	bin := buildCFixture(t, true)
	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	var text *elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			text = p
		}
	}
	_ = f.Close()
	if text == nil {
		t.Skip("fixture has no executable segment")
	}
	const loadBase = 0x555555554000
	start := loadBase + text.Vaddr&^0xfff
	end := start + (text.Vaddr&0xfff+text.Filesz+0xfff)&^0xfff

	dir := t.TempDir()
	t.Cleanup(pointProcfsAt(t, dir))
	if err := os.MkdirAll(filepath.Join(dir, "99"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, filepath.Join(dir, "99", "exe")); err != nil {
		t.Fatal(err)
	}
	maps := fmt.Sprintf("%x-%x r-xp %08x 08:01 100 %s\n", start, end, text.Off&^0xfff, bin)
	if err := os.WriteFile(filepath.Join(dir, "99", "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}

	r := &stackResolver{cache: map[string]string{}}
	want := fmt.Sprintf("prog+0x%x", text.Vaddr+0x10)
	if got := r.resolve(context.Background(), 99, loadBase+text.Vaddr+0x10); got != want {
		t.Errorf("resolve = %q, want %q", got, want)
	}
}

func TestAStrippedLibraryStillNamesItsExportedFunctions(t *testing.T) {
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	table := loadSymbolTable(lib)
	if table == nil {
		t.Fatal("no table from a stripped library; its dynamic symbols name its exported functions")
	}
	f, err := elf.Open(lib)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, _ := f.DynamicSymbols()
	for _, s := range syms {
		if s.Name == "podtrace_cold" {
			if got := table.lookup(s.Value); got != "podtrace_cold" {
				t.Errorf("lookup = %q, want podtrace_cold", got)
			}
			return
		}
	}
	t.Fatal("podtrace_cold is not exported by the fixture")
}

func TestADynamicSymbolWithoutASizeIsNotStretchedOverItsNeighbours(t *testing.T) {
	if _, held := functionSymbolsIn(&elf.File{}, elf.SHT_DYNSYM, maxCachedSymbolBytes); held != 0 {
		t.Errorf("a file with no dynamic symbols held %d bytes", held)
	}
	lib := buildSharedLibrary(t, fixtureBuildID, true)
	f, err := elf.Open(lib)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, _ := functionSymbolsIn(f, elf.SHT_DYNSYM, maxCachedSymbolBytes)
	for _, s := range syms {
		if s.Size == 0 {
			t.Errorf("sizeless dynamic symbol %q taken", s.Name)
		}
	}
}
