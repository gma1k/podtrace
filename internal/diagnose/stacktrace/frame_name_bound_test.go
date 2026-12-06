package stacktrace

import (
	"bytes"
	"context"
	"debug/elf"
	"os"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestAnOversizedSymbolNameIsCutWhenTheTableIsRead(t *testing.T) {
	f, err := elf.NewFile(bytes.NewReader(sharedNameELF(3, 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	syms, held := functionSymbols(f, maxCachedSymbolBytes)
	if len(syms) != 3 {
		t.Fatalf("symbols = %d, want 3", len(syms))
	}
	want := strings.Repeat("A", maxFunctionNameLen) + "..."
	for _, s := range syms {
		if s.Name != want {
			t.Fatalf("name is %d bytes, want %d", len(s.Name), len(want))
		}
	}
	if limit := 3*funcSymbolBytes + int64(len(want)+maxFunctionNameLen+1); held > limit {
		t.Fatalf("held = %d, want at most %d", held, limit)
	}
}

func TestANameAtTheLimitIsKeptWhole(t *testing.T) {
	f, err := elf.NewFile(bytes.NewReader(sharedNameELF(1, maxFunctionNameLen)))
	if err != nil {
		t.Fatal(err)
	}
	syms, held := functionSymbols(f, maxCachedSymbolBytes)
	if len(syms) != 1 || syms[0].Name != strings.Repeat("A", maxFunctionNameLen) {
		t.Fatalf("symbols = %+v", syms)
	}
	if held != funcSymbolBytes+int64(maxFunctionNameLen) {
		t.Fatalf("held = %d", held)
	}
}

func swapSharedSymbolTable(t *testing.T, table *symbolTable) {
	t.Helper()
	orig := sharedSymbolTables
	sharedSymbolTables = &symbolTableCache{
		statID: func(string) (fileID, bool) { return fileID{dev: 1, ino: 1}, true },
		load:   func(string) *symbolTable { return table },
	}
	t.Cleanup(func() { sharedSymbolTables = orig })
}

func TestAResolvedFrameIsBounded(t *testing.T) {
	huge := strings.Repeat("\x1bB", 1<<20)
	swapSharedSymbolTable(t, elfOnlyTable(funcSymbol{Name: huge, Value: 1}))
	got := NewResolver().ResolveFrame(context.Background(), Origin{PID: uint32(os.Getpid())}, codeAddress(t))
	if len(got) > MaxFrameNameBytes+len("...") {
		t.Fatalf("frame is %d bytes, want at most %d", len(got), MaxFrameNameBytes+len("..."))
	}
	if strings.Contains(got, "\x1b") {
		t.Fatal("frame keeps a terminal escape")
	}
}

func TestTheHotStackSectionStaysSmallWithHugeSymbolNames(t *testing.T) {
	swapSharedSymbolTable(t, elfOnlyTable(funcSymbol{Name: strings.Repeat("B", 8<<20), Value: 1}))
	addr := codeAddress(t)
	stack := []uint64{addr, addr + 1, addr + 2, addr + 3, addr + 4, addr + 5}
	evs := make(stackEvents, 0, 5)
	for i := 0; i < 5; i++ {
		evs = append(evs, &events.Event{Type: events.EventLockContention, PID: uint32(os.Getpid()), Target: string(rune('a' + i)), Stack: append([]uint64{addr + uint64(i)*8}, stack...)})
	}
	got := GenerateStackTraceSectionWithContext(evs, context.Background())
	if !strings.Contains(got, "Hot stack 1") {
		t.Fatalf("no hot stack rendered:\n%.200s", got)
	}
	if limit := 64 << 10 * 5; len(got) > limit {
		t.Fatalf("section is %d bytes, want at most %d", len(got), limit)
	}
}
