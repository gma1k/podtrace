package safeelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

const (
	textStartTextAddr   = 0x401000
	textStartModuleAddr = 0x600000
)

func textStartText(size int) rawSection {
	return rawSection{name: ".text", typ: elf.SHT_PROGBITS, addr: textStartTextAddr, data: make([]byte, size)}
}

func textStartPCLN(magic uint32, start uint64) rawSection {
	data := pclnTestHeader(binary.LittleEndian, magic, 8)
	data = append(data, make([]byte, 64)...)
	binary.LittleEndian.PutUint64(data[24:], start)
	return rawSection{name: ".gopclntab", typ: elf.SHT_PROGBITS, addr: 0x500000, data: data}
}

func textStartModule(start uint64) rawSection {
	data := make([]byte, 256)
	binary.LittleEndian.PutUint64(data[176:], start)
	return rawSection{name: ".go.module", typ: elf.SHT_PROGBITS, addr: textStartModuleAddr, data: data}
}

func textStartRelocations(offset, addend uint64) rawSection {
	data := make([]byte, 48)
	binary.LittleEndian.PutUint64(data[0:], 0x1234)
	binary.LittleEndian.PutUint64(data[16:], 0x9999)
	binary.LittleEndian.PutUint64(data[24:], offset)
	binary.LittleEndian.PutUint64(data[40:], addend)
	return rawSection{name: ".rela.dyn", typ: elf.SHT_RELA, data: data}
}

func TestGoTextStart(t *testing.T) {
	const start = textStartTextAddr + 0x40
	text := textStartText(0x100)
	noBits := textStartModule(start)
	noBits.typ = elf.SHT_NOBITS
	cut := textStartModule(start)
	cut.data = cut.data[:100]
	pastTheFile := textStartModule(0)
	pastTheFile.declared, pastTheFile.data = 1<<30, nil
	cutRelocations := textStartRelocations(textStartModuleAddr+176, start)
	cutRelocations.declared = 1 << 30
	loneModule := textStartModule(0)
	loneModule.declared = 1 << 30
	loneModule.data = nil
	emptyPCLN := rawSection{name: ".gopclntab", typ: elf.SHT_PROGBITS}
	sections := []rawSection{text, textStartPCLN(Go118PCLNTabMagic, 0), loneModule}
	if f := parseELF(t, elf.ELFCLASS64, sections); sectionPointer(f, f.Section(".go.module"), 1<<20, 8) != 0 {
		t.Error("a pointer past the end of the file was read")
	}
	for name, tc := range map[string]struct {
		typ  elf.Type
		secs []rawSection
		want uint64
		ok   bool
	}{
		"in the table header":            {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, start)}, start, true},
		"in the moduledata":              {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0), textStartModule(start)}, start, true},
		"in a relocation":                {elf.ET_DYN, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0), textStartModule(0), textStartRelocations(textStartModuleAddr+176, start)}, start, true},
		"relocations of something else":  {elf.ET_DYN, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0), textStartModule(0), textStartRelocations(1, start)}, textStartTextAddr, true},
		"relocations past the file":      {elf.ET_DYN, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0), textStartModule(0), cutRelocations}, textStartTextAddr, true},
		"recorded nowhere":               {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0)}, textStartTextAddr, true},
		"a moduledata with no content":   {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go118PCLNTabMagic, 0), noBits}, textStartTextAddr, true},
		"a moduledata cut short":         {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go118PCLNTabMagic, 0), cut}, textStartTextAddr, true},
		"a moduledata past the file":     {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go118PCLNTabMagic, 0), pastTheFile}, textStartTextAddr, true},
		"a layout with absolute entries": {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go116PCLNTabMagic, start)}, textStartTextAddr, true},
		"an empty table":                 {elf.ET_EXEC, []rawSection{text, emptyPCLN}, textStartTextAddr, true},
		"a start before .text":           {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, 0x1000)}, 0, false},
		"a start past .text":             {elf.ET_EXEC, []rawSection{text, textStartPCLN(Go120PCLNTabMagic, textStartTextAddr+0x100)}, 0, false},
		"no .text":                       {elf.ET_EXEC, []rawSection{textStartPCLN(Go120PCLNTabMagic, start)}, 0, false},
		"no function table":              {elf.ET_EXEC, []rawSection{text}, 0, false},
	} {
		f, err := elf.NewFile(bytes.NewReader(buildELFOfType(elf.ELFCLASS64, tc.typ, tc.secs)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, ok := GoTextStart(f); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %#x %v, want %#x %v", name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestGoTextStartOfA32BitExecutable(t *testing.T) {
	pcln := pclnTestHeader(binary.LittleEndian, Go118PCLNTabMagic, 4)
	pcln = append(pcln, make([]byte, 32)...)
	module := make([]byte, 128)
	binary.LittleEndian.PutUint32(module[88:], 0x40)
	f := parseELF(t, elf.ELFCLASS32, []rawSection{
		{name: ".text", typ: elf.SHT_PROGBITS, data: make([]byte, 0x100)},
		{name: ".gopclntab", typ: elf.SHT_PROGBITS, data: pcln},
		{name: ".go.module", typ: elf.SHT_PROGBITS, data: module},
	})
	if got, ok := GoTextStart(f); !ok || got != 0x40 {
		t.Errorf("%#x %v, want 0x40", got, ok)
	}
	binary.LittleEndian.PutUint32(module[88:], 0)
	f = parseELF(t, elf.ELFCLASS32, []rawSection{
		{name: ".text", typ: elf.SHT_PROGBITS, data: make([]byte, 0x100)},
		{name: ".gopclntab", typ: elf.SHT_PROGBITS, data: pcln},
		{name: ".go.module", typ: elf.SHT_PROGBITS, data: module},
	})
	if got, ok := GoTextStart(f); !ok || got != 0 {
		t.Errorf("%#x %v, want .text's start", got, ok)
	}
}
