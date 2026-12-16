package safeelf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
)

// MaxGoFunctionNameBytes bounds the function names GoFunctions keeps.
const MaxGoFunctionNameBytes = 64 << 20

var errMalformedPCLNTab = errors.New("malformed .gopclntab")

// GoFunctions is the function table of a Go 1.2 or later .gopclntab, holding
// only what a lookup by name needs: each function's entry and the offset of
// its name, and the names.
type GoFunctions struct {
	entries  []uint64
	nameOffs []uint32
	names    []byte
}

// ParseGoFunctions reads the function table of the .gopclntab data, whose
// functions are in a .text section that starts at textStart, the way
// debug/gosym reads it.
func ParseGoFunctions(data []byte, textStart uint64) (*GoFunctions, error) {
	if !IsGo12PCLNTab(data) {
		return nil, errMalformedPCLNTab
	}
	t, err := readPCLNHeader(data, textStart)
	if err != nil {
		return nil, err
	}
	g := &GoFunctions{
		entries:  make([]uint64, t.nfunc+1),
		nameOffs: make([]uint32, t.nfunc),
	}
	for i := range g.entries {
		g.entries[i] = t.field(2*uint64(i)) + t.pcBase
	}
	maxName := uint64(0)
	for i := range g.nameOffs {
		record := t.field(2*uint64(i) + 1)
		if t.funcdata > uint64(len(data)) || record > uint64(len(data)) {
			return nil, errMalformedPCLNTab
		}
		at := t.funcdata + record + t.entryFieldSize
		if at > uint64(len(data))-4 {
			return nil, errMalformedPCLNTab
		}
		g.nameOffs[i] = t.order.Uint32(data[at:])
		maxName = max(maxName, uint64(g.nameOffs[i]))
	}
	if t.nfunc > 0 {
		names, err := nameRegion(data, t.funcnametab, maxName)
		if err != nil {
			return nil, err
		}
		g.names = bytes.Clone(names)
	}
	return g, nil
}

// nameRegion returns the part of the name table from its start to the NUL
// ending the name at maxName, the furthest any function names.
func nameRegion(data []byte, funcnametab, maxName uint64) ([]byte, error) {
	if funcnametab > uint64(len(data)) || maxName >= uint64(len(data))-funcnametab {
		return nil, errMalformedPCLNTab
	}
	table := data[funcnametab:]
	nul := bytes.IndexByte(table[maxName:], 0)
	if nul < 0 {
		return nil, errMalformedPCLNTab
	}
	end := maxName + uint64(nul) + 1
	if end > MaxGoFunctionNameBytes {
		return nil, errors.New(".gopclntab function names too large to keep")
	}
	return table[:end], nil
}

// Lookup returns the entry and end address of the first function named
// name, as debug/gosym's LookupFunc finds it.
func (g *GoFunctions) Lookup(name string) (entry, end uint64, ok bool) {
	for i, off := range g.nameOffs {
		if g.nameIs(off, name) {
			return g.entries[i], g.entries[i+1], true
		}
	}
	return 0, 0, false
}

// nameIs reports whether the name at off is name.
func (g *GoFunctions) nameIs(off uint32, name string) bool {
	rest := g.names[off:]
	return len(rest) > len(name) && rest[len(name)] == 0 && string(rest[:len(name)]) == name
}

// Len returns the number of functions.
func (g *GoFunctions) Len() int { return len(g.nameOffs) }

// Bytes returns what the table holds on the heap.
func (g *GoFunctions) Bytes() uint64 {
	return 8*uint64(len(g.entries)) + 4*uint64(len(g.nameOffs)) + uint64(len(g.names))
}

// pclnHeader is where a .gopclntab keeps what reading its function table
// takes, decoded the way debug/gosym decodes each layout.
type pclnHeader struct {
	data  []byte
	order binary.ByteOrder

	nfunc uint64

	funcnametab uint64
	funcdata    uint64
	functab     uint64

	fieldSize      uint64
	entryFieldSize uint64

	pcBase uint64
}

func readPCLNHeader(data []byte, textStart uint64) (*pclnHeader, error) {
	t := &pclnHeader{data: data, order: binary.LittleEndian}
	magic := t.order.Uint32(data)
	if !knownPCLNMagic(magic) {
		t.order = binary.BigEndian
		magic = t.order.Uint32(data)
	}
	ptrSize := uint64(data[7])
	word := func(i uint64) (uint64, bool) {
		at := 8 + i*ptrSize
		if at > uint64(len(data))-ptrSize {
			return 0, false
		}
		if ptrSize == 8 {
			return t.order.Uint64(data[at:]), true
		}
		return uint64(t.order.Uint32(data[at:])), true
	}
	nfunc, _ := word(0)
	t.nfunc = nfunc & math.MaxUint32
	var ok bool
	t.fieldSize, t.entryFieldSize = ptrSize, ptrSize
	switch magic {
	case Go118PCLNTabMagic, Go120PCLNTabMagic:
		t.fieldSize, t.entryFieldSize, t.pcBase = 4, 4, textStart
		if t.funcnametab, ok = word(3); !ok {
			return nil, errMalformedPCLNTab
		}
		if t.funcdata, ok = word(7); !ok {
			return nil, errMalformedPCLNTab
		}
		t.functab = t.funcdata
	case Go116PCLNTabMagic:
		if t.funcnametab, ok = word(2); !ok {
			return nil, errMalformedPCLNTab
		}
		if t.funcdata, ok = word(6); !ok {
			return nil, errMalformedPCLNTab
		}
		t.functab = t.funcdata
	default:
		t.functab = 8 + ptrSize
	}
	if t.nfunc > MaxGoFunctionCount {
		return nil, errors.New(".gopclntab claims too many functions")
	}
	if t.functab > uint64(len(data)) || (2*t.nfunc+1)*t.fieldSize > uint64(len(data))-t.functab {
		return nil, errMalformedPCLNTab
	}
	return t, nil
}

// field returns function-table field i: entry i/2 for an even i, and the
// offset of function i/2's record for an odd one.
func (t *pclnHeader) field(i uint64) uint64 {
	b := t.data[t.functab+i*t.fieldSize:]
	if t.fieldSize == 8 {
		return t.order.Uint64(b)
	}
	return uint64(t.order.Uint32(b))
}
