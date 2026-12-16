package safeelf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unsafe"
)

// Symbol is one entry of an ELF symbol table, without its name.
type Symbol struct {
	Info    byte
	Section elf.SectionIndex
	Value   uint64
	Size    uint64
}

// ErrSymbolTableTooLarge refuses a symbol table, or its string table, that
// is over the caps or stored compressed.
var ErrSymbolTableTooLarge = errors.New("symbol table too large to parse safely")

// symbolTableVersionSections are the GNU symbol-versioning sections
// debug/elf reads whole alongside .dynsym.
var symbolTableVersionSections = []elf.SectionType{elf.SHT_GNU_VERSYM, elf.SHT_GNU_VERNEED, elf.SHT_GNU_VERDEF}

// ForEachSymbol calls fn for every symbol in f's first table of type typ,
// SHT_SYMTAB or SHT_DYNSYM, the one debug/elf would parse, skipping the
// reserved null entry, until fn returns false.
func ForEachSymbol(f *elf.File, typ elf.SectionType, fn func(name []byte, sym Symbol) bool) error {
	syms, strs, err := symbolTableData(f, typ)
	if err != nil {
		return err
	}
	var size int
	switch f.Class {
	case elf.ELFCLASS64:
		size = elf.Sym64Size
	case elf.ELFCLASS32:
		size = elf.Sym32Size
	default:
		return fmt.Errorf("unknown ELF class %v", f.Class)
	}
	if len(syms)%size != 0 {
		return errors.New("symbol table size is not a multiple of its entry size")
	}
	order := f.ByteOrder
	names := stringTable{data: strs}
	for off := size; off+size <= len(syms); off += size {
		entry := syms[off : off+size]
		var sym Symbol
		var nameOff uint32
		if f.Class == elf.ELFCLASS64 {
			nameOff = order.Uint32(entry[0:4])
			sym.Info = entry[4]
			sym.Section = elf.SectionIndex(order.Uint16(entry[6:8]))
			sym.Value = order.Uint64(entry[8:16])
			sym.Size = order.Uint64(entry[16:24])
		} else {
			nameOff = order.Uint32(entry[0:4])
			sym.Value = uint64(order.Uint32(entry[4:8]))
			sym.Size = uint64(order.Uint32(entry[8:12]))
			sym.Info = entry[12]
			sym.Section = elf.SectionIndex(order.Uint16(entry[14:16]))
		}
		if !fn(names.at(nameOff), sym) {
			return nil
		}
	}
	return nil
}

// shortNameScan is how far a name lookup scans for its NUL before it turns
// to the index of long runs. Most symbol names are shorter.
const shortNameScan = 256

// stringTable returns the NUL-terminated strings of an ELF string table.
type stringTable struct {
	data    []byte
	runs    []nulFreeRun
	indexed bool
}

// nulFreeRun is data[start:end], a run without a NUL that a NUL, or the end
// of the table, follows.
type nulFreeRun struct {
	start, end int
}

// at returns the NUL-terminated string at off, or nil when off is outside
// the table or the string is unterminated, as debug/elf does.
func (t *stringTable) at(off uint32) []byte {
	if uint64(off) >= uint64(len(t.data)) {
		return nil
	}
	start := int(off)
	head := t.data[start:min(len(t.data), start+shortNameScan)]
	if end := bytes.IndexByte(head, 0); end >= 0 {
		return head[:end]
	}
	end, ok := t.runEnd(start)
	if !ok || end >= len(t.data) {
		return nil
	}
	return t.data[start:end]
}

// runEnd returns the end of the long NUL-free run holding pos.
func (t *stringTable) runEnd(pos int) (int, bool) {
	if !t.indexed {
		t.runs = longNulFreeRuns(t.data)
		t.indexed = true
	}
	i := sort.Search(len(t.runs), func(i int) bool { return t.runs[i].end > pos })
	if i == len(t.runs) || t.runs[i].start > pos {
		return 0, false
	}
	return t.runs[i].end, true
}

// longNulFreeRuns returns data's NUL-free runs of at least shortNameScan
// bytes, in order. There are at most len(data)/shortNameScan of them.
func longNulFreeRuns(data []byte) []nulFreeRun {
	var runs []nulFreeRun
	start := 0
	for i, c := range data {
		if c != 0 {
			continue
		}
		if i-start >= shortNameScan {
			runs = append(runs, nulFreeRun{start: start, end: i})
		}
		start = i + 1
	}
	if len(data)-start >= shortNameScan {
		runs = append(runs, nulFreeRun{start: start, end: len(data)})
	}
	return runs
}

// symbolTableData returns the raw entries of f's first symbol table of type
// typ and the string table it links to, both within MaxSymbolTableSize.
func symbolTableData(f *elf.File, typ elf.SectionType) (syms, strs []byte, err error) {
	sec := f.SectionByType(typ)
	if sec == nil {
		return nil, nil, elf.ErrNoSymbols
	}
	if sec.Link == 0 || int(sec.Link) >= len(f.Sections) {
		return nil, nil, errors.New("symbol table has an invalid string table link")
	}
	strtab := f.Sections[sec.Link]
	if !storedPlainWithin(sec, MaxSymbolTableSize) || !storedPlainWithin(strtab, MaxSymbolTableSize) {
		return nil, nil, ErrSymbolTableTooLarge
	}
	if syms, err = SectionDataWithin(sec, MaxSymbolTableSize); err != nil {
		return nil, nil, err
	}
	if strs, err = SectionDataWithin(strtab, MaxSymbolTableSize); err != nil {
		return nil, nil, err
	}
	return syms, strs, nil
}

// storedPlainWithin reports whether s is stored uncompressed and within
// limit. No toolchain compresses a symbol or string table; a compressed one
// would be inflated in full before any of it is used.
func storedPlainWithin(s *elf.Section, limit uint64) bool {
	return s.Flags&elf.SHF_COMPRESSED == 0 && !strings.HasPrefix(s.Name, ".zdebug") && s.Size <= limit
}

// materializedSymbolBytes is what one symbol costs once debug/elf and cilium
// have materialised it, its raw entry and name aside: debug/elf's record.
const materializedSymbolBytes = 2*uint64(unsafe.Sizeof(elf.Symbol{})) + symbolMapEntryBytes

// symbolMapEntryBytes is one entry of cilium's name-to-address map.
const symbolMapEntryBytes = 96

// SymbolTableWithinCap reports whether debug/elf can materialise f's symbol
// table of type typ, the way Symbols, DynamicSymbols and cilium's
// link.Executable do, within the caps: the table and its string table are
// bounded in size, and what materialising them costs, per symbol the raw
// entry, the records and map entry built from it and the name both as read
// and as copied, is within MaxMaterializedSymbolBytes.
func SymbolTableWithinCap(f *elf.File, typ elf.SectionType) bool {
	_, ok := materializedCost(f, typ, MaxMaterializedSymbolBytes)
	return ok
}

// SymbolTablesWithinCap reports whether every symbol table f carries can be
// materialised together within MaxMaterializedSymbolBytes.
func SymbolTablesWithinCap(f *elf.File) bool {
	static, ok := materializedCost(f, elf.SHT_SYMTAB, MaxMaterializedSymbolBytes)
	if !ok {
		return false
	}
	_, ok = materializedCost(f, elf.SHT_DYNSYM, MaxMaterializedSymbolBytes-static)
	return ok
}

// materializedCost returns what materialising f's table of type typ costs,
// and false when that is over limit or the table cannot be read within the
// caps.
func materializedCost(f *elf.File, typ elf.SectionType, limit uint64) (uint64, bool) {
	sec := f.SectionByType(typ)
	if sec == nil {
		return 0, true
	}
	if typ == elf.SHT_DYNSYM {
		for _, vt := range symbolTableVersionSections {
			if s := f.SectionByType(vt); s != nil && !storedPlainWithin(s, MaxSymbolTableSize) {
				return 0, false
			}
		}
	}
	entry := uint64(elf.Sym64Size)
	if f.Class == elf.ELFCLASS32 {
		entry = elf.Sym32Size
	}
	perSymbol := entry + materializedSymbolBytes
	if records := sec.Size / entry; records > 0 && records-1 > limit/perSymbol {
		return 0, false
	}
	var cost uint64
	err := ForEachSymbol(f, typ, func(name []byte, _ Symbol) bool {
		cost += perSymbol + 2*uint64(len(name))
		return cost <= limit
	})
	return cost, err == nil && cost <= limit
}
