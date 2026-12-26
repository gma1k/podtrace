package safeelf

import (
	"bytes"
	"debug/elf"
	"io"
	"runtime"
	"testing"
)

func sectionOver(data []byte, claimed uint64) *elf.Section {
	reader := io.NewSectionReader(bytes.NewReader(data), 0, int64(claimed))
	return &elf.Section{SectionHeader: elf.SectionHeader{Name: ".symtab", Type: elf.SHT_SYMTAB, Size: claimed, FileSize: claimed}, ReaderAt: reader}
}

func TestASectionLargerThanItsFileIsRefusedBeforeItIsAllocated(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	data, err := SectionDataWithin(sectionOver(make([]byte, 100), 60<<20), 64<<20)
	runtime.ReadMemStats(&after)
	if err == nil || data != nil {
		t.Fatalf("read %d bytes from a file of 100, err %v", len(data), err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Errorf("allocated %d MiB", got>>20)
	}
}
