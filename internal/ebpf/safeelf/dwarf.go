package safeelf

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Bounds on what debug/dwarf allocates up front in dwarf.New. It keeps a
// record per unit header, and it parses the abbreviation table at every
// distinct offset a unit names, from that offset to the table's end.
const (
	MaxDWARFUnits = 1 << 17

	MaxDWARFAbbrevCost = uint64(64) << 20

	abbrevEntryCost = 64
	abbrevFieldCost = 24
)

// Bounds on what decoding one entry costs. debug/dwarf decodes every field
// an entry's abbreviation lists, those that take no bytes of .debug_info
// too, and copies every string field up to its NUL, out of .debug_str for
// each reference to it.
const (
	MaxDWARFAbbrevAttributes = 64

	MaxDWARFStringRun = 64 << 10

	MaxDWARFInfoRun = 1 << 20
)

// maxLEB128Len is the longest LEB128 number a 64-bit value needs. debug/dwarf
// reads longer ones and keeps the low 64 bits; only a hostile file writes
// one, to make every abbreviation table read from inside it rescan the run.
const maxLEB128Len = 10

var (
	errOverlongLEB128    = errors.New("dwarf abbreviation has an overlong LEB128 number")
	errTooManyAttributes = fmt.Errorf("dwarf abbreviation has more than %d attributes", MaxDWARFAbbrevAttributes)
	errDWARFBudgetSpent  = errors.New("dwarf walk exceeded its work budget")
	errDWARFRunTooLong   = errors.New("dwarf section has a run without a NUL longer than any real string")
	errLEB128Truncated   = errors.New("truncated LEB128 number")
)

// dwarfReaderSections are the sections a dwarf.Reader decodes entries from.
// Line tables, ranges, location lists and type units are only reached through
// other dwarf.Data methods, which nothing here calls.
var dwarfReaderSections = []string{"abbrev", "info", "str", "line_str", "str_offsets", "addr"}

var errRelocatableDWARF = errors.New("dwarf in a relocatable object needs relocations, which are not applied")

// DWARF returns the debug information of f for walking with a Reader,
// within the caps above.
//
// Unlike elf.File.DWARF it applies no relocation sections. A linked
// executable or shared object already has its debug sections relocated, and
// applying a hostile file's relocations reads relocation and symbol tables
// that no cap bounds. A relocatable object, which does need them, is refused.
func DWARF(f *elf.File) (*DWARFData, error) {
	if f.Type == elf.ET_REL {
		return nil, errRelocatableDWARF
	}
	sections, err := dwarfReaderSectionSizes(f)
	if err != nil {
		return nil, err
	}
	data := make(map[string][]byte, len(sections))
	for _, s := range sections {
		b, err := readSection(s.section, s.size)
		if err != nil {
			return nil, err
		}
		data[s.suffix] = b
	}
	if err := dwarfParseCostWithinCap(data["info"], data["abbrev"]); err != nil {
		return nil, err
	}
	if err := stringRunsWithinCap(data); err != nil {
		return nil, err
	}
	d, err := dwarf.New(data["abbrev"], nil, nil, data["info"], nil, nil, nil, data["str"])
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"line_str", "str_offsets", "addr"} {
		if b := data[name]; b != nil {
			_ = d.AddSection(".debug_"+name, b)
		}
	}
	strs := uint64(len(data["info"]) + len(data["str"]) + len(data["line_str"]))
	work, stringBytes := walkBudgetFor(uint64(len(data["info"])), strs)
	return BudgetedDWARF(d, work, stringBytes), nil
}

// stringRunsWithinCap refuses string data debug/dwarf would copy too much
// of per field: a field copies from its offset to the next NUL, and every
// field of every entry can name the same long run.
func stringRunsWithinCap(data map[string][]byte) error {
	for name, limit := range map[string]int{"str": MaxDWARFStringRun, "line_str": MaxDWARFStringRun, "info": MaxDWARFInfoRun} {
		if longestNulFreeRun(data[name]) > limit {
			return fmt.Errorf("%s: %w", name, errDWARFRunTooLong)
		}
	}
	return nil
}

// longestNulFreeRun returns the length of b's longest run of bytes that are
// not NUL.
func longestNulFreeRun(b []byte) int {
	longest := 0
	for len(b) > 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return max(longest, len(b))
		}
		longest = max(longest, i)
		b = b[i+1:]
	}
	return longest
}

type sizedSection struct {
	suffix  string
	section *elf.Section
	size    uint64
}

// dwarfReaderSectionSizes picks the first section of each name the Reader
// uses and the size reading it costs, refusing a total over
// MaxDWARFTotalSize.
func dwarfReaderSectionSizes(f *elf.File) ([]sizedSection, error) {
	var picked []sizedSection
	var total uint64
	for _, s := range f.Sections {
		suffix := dwarfSuffix(s.Name)
		if !isReaderSection(suffix) || hasSuffix(picked, suffix) {
			continue
		}
		size := s.Size
		if strings.HasPrefix(s.Name, ".zdebug") && s.Flags&elf.SHF_COMPRESSED == 0 {
			size = zdebugDeclaredSize(s)
		}
		if size > MaxDWARFTotalSize-total {
			return nil, fmt.Errorf("dwarf sections exceed %d bytes", MaxDWARFTotalSize)
		}
		total += size
		picked = append(picked, sizedSection{suffix: suffix, section: s, size: size})
	}
	return picked, nil
}

func hasSuffix(picked []sizedSection, suffix string) bool {
	for _, p := range picked {
		if p.suffix == suffix {
			return true
		}
	}
	return false
}

func dwarfSuffix(name string) string {
	switch {
	case strings.HasPrefix(name, ".debug_"):
		return name[len(".debug_"):]
	case strings.HasPrefix(name, ".zdebug_"):
		return name[len(".zdebug_"):]
	}
	return ""
}

func isReaderSection(suffix string) bool {
	for _, s := range dwarfReaderSections {
		if s == suffix {
			return true
		}
	}
	return false
}

// zdebugDeclaredSize returns the uncompressed size a .zdebug_* section's
// "ZLIB" header declares.
func zdebugDeclaredSize(s *elf.Section) uint64 {
	if s.Type == elf.SHT_NOBITS || s.ReaderAt == nil {
		return s.Size
	}
	var header [12]byte
	if n, _ := s.ReadAt(header[:], 0); n != len(header) || string(header[:4]) != "ZLIB" {
		return s.Size
	}
	return binary.BigEndian.Uint64(header[4:])
}

// dwarfParseCostWithinCap walks the unit headers of info and the abbreviation
// tables they name the way dwarf.New will, and refuses data that would make
// it allocate past MaxDWARFUnits or MaxDWARFAbbrevCost.
func dwarfParseCostWithinCap(info, abbrev []byte) error {
	offsets, err := dwarfAbbrevOffsets(info)
	if err != nil {
		return err
	}
	slices.Sort(offsets)
	var cost uint64
	for _, off := range slices.Compact(offsets) {
		c, err := abbrevTableCost(abbrev, off)
		if err != nil {
			return err
		}
		cost += c
		if cost > MaxDWARFAbbrevCost {
			return fmt.Errorf("dwarf abbreviation tables too costly to parse: over %d bytes", MaxDWARFAbbrevCost)
		}
	}
	return nil
}

// dwarfAbbrevOffsets returns the abbreviation offset of every non-empty unit
// in info, refusing more than MaxDWARFUnits before it allocates for them.
func dwarfAbbrevOffsets(info []byte) ([]uint64, error) {
	order, ok := dwarfByteOrder(info)
	if !ok {
		return nil, nil
	}
	n := 0
	walkUnits(info, order, func([]byte, bool) bool {
		n++
		return n <= MaxDWARFUnits
	})
	if n > MaxDWARFUnits {
		return nil, fmt.Errorf("dwarf has more than %d units", MaxDWARFUnits)
	}
	offsets := make([]uint64, 0, n)
	walkUnits(info, order, func(body []byte, is64 bool) bool {
		if off, ok := unitAbbrevOffset(body, order, is64); ok {
			offsets = append(offsets, off)
		}
		return true
	})
	return offsets, nil
}

// walkUnits calls fn with the body of each non-empty unit in info until fn
// returns false or the unit headers stop making sense.
func walkUnits(info []byte, order binary.ByteOrder, fn func(body []byte, is64 bool) bool) {
	for off := uint64(0); off < uint64(len(info)); {
		length, is64, hdr, ok := unitLength(info[off:], order)
		if !ok {
			return
		}
		body := off + hdr
		if length > uint64(len(info))-body {
			return
		}
		off = body + length
		if length > 0 && !fn(info[body:off], is64) {
			return
		}
	}
}

// dwarfByteOrder reads the byte order from the version of the first unit, as
// dwarf.New does.
func dwarfByteOrder(info []byte) (binary.ByteOrder, bool) {
	at := 4
	if len(info) >= 4 && binary.LittleEndian.Uint32(info) == 0xffffffff {
		at = 12
	}
	if len(info) < at+2 {
		return nil, false
	}
	switch x, y := info[at], info[at+1]; {
	case x == 0 && y != 0:
		return binary.BigEndian, true
	case y == 0 && x != 0:
		return binary.LittleEndian, true
	}
	return nil, false
}

// unitLength decodes a unit's initial length field and returns the length,
// whether the unit is 64-bit DWARF and the size of the length field.
func unitLength(b []byte, order binary.ByteOrder) (length uint64, is64 bool, hdr uint64, ok bool) {
	if len(b) < 4 {
		return 0, false, 0, false
	}
	l32 := order.Uint32(b)
	switch {
	case l32 == 0xffffffff:
		if len(b) < 12 {
			return 0, false, 0, false
		}
		return order.Uint64(b[4:]), true, 12, true
	case l32 >= 0xfffffff0:
		return 0, false, 0, false
	}
	return uint64(l32), false, 4, true
}

// unitAbbrevOffset reads the abbreviation offset from a unit's body, which
// follows the version, and in DWARF 5 the unit type and address size.
func unitAbbrevOffset(body []byte, order binary.ByteOrder, is64 bool) (uint64, bool) {
	if len(body) < 2 {
		return 0, false
	}
	at := 2
	if order.Uint16(body) >= 5 {
		at += 2
	}
	width := 4
	if is64 {
		width = 8
	}
	if len(body) < at+width {
		return 0, false
	}
	if is64 {
		return order.Uint64(body[at:]), true
	}
	return uint64(order.Uint32(body[at:])), true
}

// formImplicitConst is DW_FORM_implicit_const, whose value is stored in the
// abbreviation itself.
const formImplicitConst = 0x21

// abbrevTableCost returns what dwarf.New allocates to parse the abbreviation
// table at off: an entry per abbreviation and a field per attribute.
func abbrevTableCost(abbrev []byte, off uint64) (uint64, error) {
	if off >= uint64(len(abbrev)) {
		return 0, nil
	}
	b := abbrev[off:]
	var cost uint64
	for {
		id, err := uleb(&b)
		if err != nil || id&math.MaxUint32 == 0 {
			return cost, overlong(err)
		}
		if _, err := uleb(&b); err != nil || len(b) == 0 {
			return cost, overlong(err)
		}
		b = b[1:]
		cost += abbrevEntryCost
		for attrs := 0; ; attrs++ {
			attr, err := uleb(&b)
			if err != nil {
				return cost, overlong(err)
			}
			form, err := uleb(&b)
			if err != nil {
				return cost, overlong(err)
			}
			if attr == 0 && form == 0 {
				break
			}
			if attrs == MaxDWARFAbbrevAttributes {
				return 0, errTooManyAttributes
			}
			if form&math.MaxUint32 == formImplicitConst {
				if _, err := uleb(&b); err != nil {
					return cost, overlong(err)
				}
			}
			cost += abbrevFieldCost
			if cost > MaxDWARFAbbrevCost {
				return cost, nil
			}
		}
	}
}

// overlong passes on errOverlongLEB128 and drops a truncation, which
// dwarf.New reports itself.
func overlong(err error) error {
	if errors.Is(err, errOverlongLEB128) {
		return err
	}
	return nil
}

// uleb consumes one LEB128 number from b, keeping the low 64 bits as
// debug/dwarf does.
func uleb(b *[]byte) (uint64, error) {
	var v uint64
	for i, c := range *b {
		if i == maxLEB128Len {
			return 0, errOverlongLEB128
		}
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c&0x80 == 0 {
			*b = (*b)[i+1:]
			return v, nil
		}
	}
	return 0, errLEB128Truncated
}
