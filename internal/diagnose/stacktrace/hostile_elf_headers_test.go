package stacktrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/gma1k/podtrace/internal/safeconv"
)

func extendedSectionCountCopy(t *testing.T, sections uint64) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeDir, err := os.OpenRoot(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exeDir.Close() }()
	raw, err := exeDir.ReadFile(filepath.Base(exe))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := elf.NewFile(bytes.NewReader(raw)); err != nil || raw[elf.EI_CLASS] != byte(elf.ELFCLASS64) {
		t.Skip("the test binary is not a 64-bit ELF")
	}
	le := binary.LittleEndian
	oldOff, count := le.Uint64(raw[40:]), uint64(le.Uint16(raw[60:]))
	for len(raw)%64 != 0 {
		raw = append(raw, 0)
	}
	shoff := uint64(len(raw))
	raw = append(raw, raw[oldOff:oldOff+count*64]...)
	le.PutUint64(raw[40:], shoff)
	le.PutUint16(raw[60:], 0)
	le.PutUint64(raw[shoff+32:], sections)
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("extended", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(safeconv.Uint64ToInt64(shoff + sections*64)); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "extended")
}

func TestAFileDeclaringMoreSectionsThanTheCapIsNotParsed(t *testing.T) {
	path := extendedSectionCountCopy(t, 1<<17)
	f, err := elf.Open(path)
	if err != nil {
		t.Fatalf("the fixture is not an ELF debug/elf accepts: %v", err)
	}
	if len(f.Sections) != 1<<17 {
		t.Fatalf("debug/elf read %d sections", len(f.Sections))
	}
	_ = f.Close()
	if segs := readLoadSegments(path); segs != nil {
		t.Errorf("load segments %v read from headers too costly to parse", segs)
	}
	if table := loadSymbolTable(path); table != nil {
		t.Error("a symbol table was loaded from headers too costly to parse")
	}
	if _, _, ok := readIndexedFile(path, path); ok {
		t.Error("a file with headers too costly to parse was indexed")
	}
}
