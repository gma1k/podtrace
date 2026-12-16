package safeelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/safeconv"
)

func symbolsNamingOneRun(symbols, run int) []rawSection {
	table := make([]byte, elf.Sym64Size*(symbols+1))
	for i := 1; i <= symbols; i++ {
		e := table[i*elf.Sym64Size:]
		binary.LittleEndian.PutUint32(e[0:], 1)
		e[4] = byte(elf.STT_FUNC) | byte(elf.STB_GLOBAL)<<4
		binary.LittleEndian.PutUint16(e[6:], 1)
	}
	names := append(append([]byte{0}, bytes.Repeat([]byte{'A'}, run)...), 0)
	return []rawSection{
		{name: ".table", typ: elf.SHT_SYMTAB, link: 2, entsize: elf.Sym64Size, data: table},
		{name: ".names", typ: elf.SHT_STRTAB, data: names},
	}
}

func TestSymbolsNamingOneLongRunAreWalkedInLinearTime(t *testing.T) {
	const symbols, run = 20000, 8 << 20
	f := parseELF(t, elf.ELFCLASS64, symbolsNamingOneRun(symbols, run))
	start := time.Now()
	seen := 0
	err := ForEachSymbol(f, elf.SHT_SYMTAB, func(name []byte, _ Symbol) bool {
		if len(name) != run {
			t.Fatalf("name of %d bytes, want %d", len(name), run)
		}
		seen++
		return true
	})
	if err != nil || seen != symbols {
		t.Fatalf("walked %d symbols: %v", seen, err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("walking %d symbols that name one %d-byte run took %v", symbols, run, elapsed)
	}
}

func TestLongSymbolNamesAreReadExactly(t *testing.T) {
	long := strings.Repeat("x", 3*shortNameScan)
	data := []byte("\x00short\x00" + long + "\x00" + strings.Repeat("y", 2*shortNameScan))
	names := stringTable{data: data}
	if got := names.at(1); string(got) != "short" {
		t.Errorf("at(1) = %q", got)
	}
	if got := names.at(7); string(got) != long {
		t.Errorf("a long name came back %d bytes long, want %d", len(got), len(long))
	}
	if got := names.at(7 + shortNameScan); string(got) != long[shortNameScan:] {
		t.Errorf("a long name's suffix came back %d bytes long", len(got))
	}
	if got := names.at(safeconv.IntToUint32(len(data) - shortNameScan - 1)); got != nil {
		t.Errorf("a long unterminated name = %d bytes, want nil", len(got))
	}
	if got := names.at(safeconv.IntToUint32(8 + len(long))); got != nil {
		t.Errorf("a name in an unterminated run = %d bytes, want nil", len(got))
	}
}

func TestLongNulFreeRunsListsOnlyLongRuns(t *testing.T) {
	data := []byte("ab\x00" + strings.Repeat("z", shortNameScan) + "\x00c\x00" + strings.Repeat("w", shortNameScan))
	runs := longNulFreeRuns(data)
	want := []nulFreeRun{{3, 3 + shortNameScan}, {6 + shortNameScan, len(data)}}
	if len(runs) != 2 || runs[0] != want[0] || runs[1] != want[1] {
		t.Fatalf("runs = %v, want %v", runs, want)
	}
}
