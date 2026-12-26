package safeelf

import (
	"debug/elf"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// Where Go 1.18 and later record runtime.text, the address function-table
// entries count from: up to Go 1.25 in the .gopclntab header, from Go 1.26 on
// in the moduledata, which has its own section then. Both are in pointers from
// the start of the section, the header's after its 8 fixed bytes.
const (
	pclnTextStartWord      = 2
	moduledataTextWord     = 22
	maxRelocationTableSize = 64 << 20
)

// GoTextStart returns the address the function table of the Go executable f
// counts its functions from. That is not where .text starts when a C linker
// built the executable, as it does with cgo: C startup code comes first, so
// taking one for the other puts every function at a wrong address.
func GoTextStart(f *elf.File) (uint64, bool) {
	text := f.Section(".text")
	pcln := f.Section(".gopclntab")
	if text == nil || pcln == nil {
		return 0, false
	}
	start := recordedTextStart(f, pcln)
	if start == 0 {
		return text.Addr, true
	}
	if start < text.Addr || start-text.Addr >= text.Size {
		return 0, false
	}
	return start, true
}

// recordedTextStart returns runtime.text as f records it, or 0 when it does
// not.
func recordedTextStart(f *elf.File, pcln *elf.Section) uint64 {
	magic, err := SectionPrefix(pcln, 4)
	if err != nil || len(magic) < 4 {
		return 0
	}
	if m := f.ByteOrder.Uint32(magic); m != Go118PCLNTabMagic && m != Go120PCLNTabMagic {
		return 0
	}
	ptrSize := uint64(4)
	if f.Class == elf.ELFCLASS64 {
		ptrSize = 8
	}
	if start := sectionPointer(f, pcln, 8+pclnTextStartWord*ptrSize, ptrSize); start != 0 {
		return start
	}
	if module := f.Section(".go.module"); module != nil {
		return sectionPointer(f, module, moduledataTextWord*ptrSize, ptrSize)
	}
	return 0
}

// sectionPointer reads the pointer at offset off of sec, from the relocation
// that sets it when the file leaves it 0, as linkers may in a
// position-independent executable.
func sectionPointer(f *elf.File, sec *elf.Section, off, ptrSize uint64) uint64 {
	if sec.Type == elf.SHT_NOBITS || off+ptrSize > sec.Size {
		return 0
	}
	b := make([]byte, ptrSize)
	if _, err := sec.ReadAt(b, safeconv.Uint64ToInt64(off)); err != nil {
		return 0
	}
	if v := readPointer(b, f.ByteOrder, safeconv.Uint64ToInt(ptrSize)); v != 0 || ptrSize != 8 {
		return v
	}
	return relocatedPointer(f, sec.Addr+off)
}

// relocatedPointer returns the addend of the .rela.dyn relocation of the
// 64-bit pointer at addr, or 0.
func relocatedPointer(f *elf.File, addr uint64) uint64 {
	const entrySize = 24
	rela := f.Section(".rela.dyn")
	if f.Type != elf.ET_DYN || rela == nil {
		return 0
	}
	table, err := SectionDataWithin(rela, maxRelocationTableSize)
	if err != nil {
		return 0
	}
	for ; len(table) >= entrySize; table = table[entrySize:] {
		if f.ByteOrder.Uint64(table) == addr {
			return f.ByteOrder.Uint64(table[16:])
		}
	}
	return 0
}
