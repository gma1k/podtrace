//go:build linux

package probes

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const cgoSource = `package main

// static int twice(int x) { return 2 * x; }
import "C"

//go:noinline
func answer() int { return int(C.twice(21)) }

func main() { println(answer()) }
`

func cgoExecutable(t *testing.T, flags ...string) string {
	t.Helper()
	for _, tool := range []string{"go", "gcc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("cannot build a cgo executable: %v", err)
		}
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"main.go": cgoSource, "go.mod": "module cgofixture\n\ngo 1.21\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "fixture")
	cmd := exec.Command("go", append(append([]string{"build"}, flags...), "-ldflags=-linkmode=external", "-o", bin, ".")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "CC=gcc")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build a cgo executable: %v\n%s", err, out)
	}
	return bin
}

func symbolAddress(t *testing.T, bin, name string) (*elf.File, uint64) {
	t.Helper()
	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	symbols, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range symbols {
		if s.Name == name {
			return f, s.Value
		}
	}
	t.Fatalf("%s is not in the symbol table", name)
	return nil, 0
}

func TestProbesOfAnExternallyLinkedGoExecutableLandOnTheirFunction(t *testing.T) {
	for _, mode := range []string{"exe", "pie"} {
		t.Run(mode, func(t *testing.T) {
			bin := cgoExecutable(t, "-buildmode="+mode)
			f, addr := symbolAddress(t, bin, "main.answer")
			text := f.Section(".text")
			want := addr - text.Addr + text.Offset
			entry, returns, ok := goFuncReturns(bin, "main.answer")
			if !ok || entry != want || len(returns) == 0 {
				t.Fatalf("entry %#x with %d returns, %v; the function is at %#x", entry, len(returns), ok, want)
			}
		})
	}
}

func TestAGoTableCountingFromOutsideTextIsRefused(t *testing.T) {
	pcln := make([]byte, 128)
	copy(pcln, []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8})
	pcln[25] = 1
	path := filepath.Join(t.TempDir(), "exe")
	content := buildELFWithSections([]fixtureSection{
		{name: ".text", typ: shtProgbits, data: make([]byte, 64)},
		{name: ".gopclntab", typ: shtProgbits, data: pcln},
	})
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := parseGoBinary(path); ok {
		t.Error("functions counted from outside .text were accepted")
	}
}
