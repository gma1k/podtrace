package stacktrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestATableReadFromAnotherFileIsNotKeptUnderTheFirst(t *testing.T) {
	first, second := fileID{dev: 1, ino: 1}, fileID{dev: 1, ino: 2}
	for name, c := range map[string]struct {
		table *symbolTable
		after fileID
		kept  bool
	}{
		"same file":               {&symbolTable{id: first}, first, true},
		"table without identity":  {&symbolTable{}, first, true},
		"swapped before the read": {&symbolTable{id: second}, first, false},
		"no table, same file":     {nil, first, true},
		"no table, swapped":       {nil, second, false},
	} {
		stats := 0

		cache := &symbolTableCache{
			statID: func(string) (fileID, bool) {
				stats++
				if stats == 1 {
					return first, true
				}
				return c.after, true
			},
			load: func(string) *symbolTable { return c.table },
		}
		got := cache.get("/proc/1/exe")
		if kept := len(cache.entries) == 1; kept != c.kept {
			t.Errorf("%s: cached = %v", name, kept)
		}
		if !c.kept && got != nil {
			t.Errorf("%s: a table of another file was returned", name)
		}
	}
}

func TestAFileRewrittenInPlaceIsAnotherFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, ok := statFileID(path)
	if !ok || before.changed == 0 {
		t.Fatalf("identity = %+v, %v", before, ok)
	}
	modified := time.Unix(1, 0)
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(path, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
	if after, _ := statFileID(path); after == before || after.ino != before.ino {
		t.Errorf("identity stayed %+v though the contents changed", after)
	}
}

func TestAClaimedTableSizeAllocatesNothing(t *testing.T) {
	image := sharedNameELF(1, 1)
	symtabHeader := binary.LittleEndian.Uint64(image[40:]) + 64
	binary.LittleEndian.PutUint64(image[symtabHeader+32:], 60<<20/elf.Sym64Size*elf.Sym64Size)
	f, err := elf.NewFile(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	if got := symbolCapacity(f, elf.SHT_SYMTAB, maxCachedSymbolBytes); got < 1_000_000 {
		t.Fatalf("the fixture claims room for only %d symbols", got)
	}
	if got := allocatedDuring(func() { functionSymbolsIn(f, elf.SHT_SYMTAB, maxCachedSymbolBytes) }); got > 16<<20 {
		t.Errorf("a file of %d bytes made the parser allocate %d MiB", len(image), got>>20)
	}
}
