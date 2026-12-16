//go:build linux

package probes

import (
	"debug/elf"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheStructIndexKeepsNamesOnlyUpToItsCap(t *testing.T) {
	const nameLen = 60 << 10
	structs := maxIndexedStructNameBytes/nameLen + 8
	var b dwarfBuilder
	for i := range structs {
		b.leafStruct(fmt.Sprintf("%08d%s", i, strings.Repeat("s", nameLen-8)))
	}
	idx := indexDWARFStructs(b.data(t))
	kept := 0
	for name := range idx {
		kept += len(name)
	}
	if kept > maxIndexedStructNameBytes || len(idx) >= structs {
		t.Fatalf("kept %d names, %d bytes; want the index to stop at %d bytes", len(idx), kept, maxIndexedStructNameBytes)
	}
	if len(idx) < structs-16 {
		t.Fatalf("kept only %d of %d names", len(idx), structs)
	}
}

func TestSymbolsWithNamesLongerThanAnyRealOneAreNotMatched(t *testing.T) {
	long := strings.Repeat("x", maxMatchedSymbolNameLen) + "SSL_write"
	path := filepath.Join(t.TempDir(), "lib.so")
	writeTestELF(t, path, append([]testSection{{name: ".text", typ: shtProgbits, flags: shfAlloc | shfExec, addr: testTextVA, data: make([]byte, 64)}},
		functionSymtab(3, namedAddress{long, testTextVA + 0x10}, namedAddress{"my_SSL_write", testTextVA + 0x20})...))
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got := findSymbolsContaining(f, 10, "SSL_write")
	if len(got) != 1 || got[0] != testTextVA+0x20 {
		t.Fatalf("matched %#x, want only the real name's address", got)
	}
}
