package safeelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"slices"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// Bounds on what debug/elf's NewFile allocates while it parses the headers.
const (
	MaxSectionCount = 1 << 16

	MaxProgramCount = 1 << 16

	MaxHeaderTableSize = 4 << 20

	MaxSectionNameTableSize = 1 << 20

	MaxSectionNameBytes = 1 << 20
)

// ErrHeadersTooCostly refuses an ELF whose headers would make debug/elf
// allocate or copy past the caps above.
var ErrHeadersTooCostly = errors.New("elf headers too costly to parse safely")

// File is an ELF parsed by NewFile from a file it holds open. Close releases
// the file.
type File struct {
	*elf.File
	file *os.File
}

// Close closes the file the ELF was parsed from.
func (f *File) Close() error {
	if f == nil || f.file == nil {
		return nil
	}
	return f.file.Close()
}

// FileOf parses the ELF f holds open with NewFile. On success the returned
// File owns f; on error f stays the caller's to close.
func FileOf(f *os.File) (*File, error) {
	ef, err := NewFile(f)
	if err != nil {
		return nil, err
	}
	return &File{File: ef, file: f}, nil
}

// NewFile parses the ELF r holds the way elf.NewFile does, after checking
// that its headers are within the caps above.
func NewFile(r io.ReaderAt) (*elf.File, error) {
	p := &pinnedReader{r: r}
	if err := checkHeaders(p); err != nil {
		return nil, err
	}
	f, err := elf.NewFile(p)
	p.unpin()
	return f, err
}

// pinnedReader serves the byte ranges it has pinned from the copy taken when
// they were first read, and every other byte from r.
type pinnedReader struct {
	r      io.ReaderAt
	pinned []pinnedRange
}

type pinnedRange struct {
	off  int64
	data []byte
}

func (p *pinnedReader) ReadAt(b []byte, off int64) (int, error) {
	for _, pr := range p.pinned {
		if off >= pr.off && off-pr.off <= int64(len(pr.data)) && int64(len(b)) <= int64(len(pr.data))-(off-pr.off) {
			return copy(b, pr.data[off-pr.off:]), nil
		}
	}
	n, err := p.r.ReadAt(b, off)
	for _, pr := range p.pinned {
		overlay(b[:n], off, pr)
	}
	return n, err
}

// overlay copies the part of pr that overlaps b, which holds the bytes at
// off, over b.
func overlay(b []byte, off int64, pr pinnedRange) {
	start := max(off, pr.off)
	end := min(off+int64(len(b)), pr.off+int64(len(pr.data)))
	if start < end {
		copy(b[start-off:end-off], pr.data[start-pr.off:end-pr.off])
	}
}

// pin reads n bytes at off through p, so bytes pinned before win, and pins
// them. It returns what it read, which is short only at the end of the file.
func (p *pinnedReader) pin(off, n uint64) ([]byte, error) {
	if off > math.MaxInt64 || n > MaxHeaderTableSize {
		return nil, errPinOutOfRange
	}
	b := make([]byte, n)
	at := safeconv.Uint64ToInt64(off)
	got, err := p.ReadAt(b, at)
	if got < len(b) && err == nil {
		err = io.ErrUnexpectedEOF
	}
	b = b[:got]
	p.pinned = append(p.pinned, pinnedRange{off: at, data: b})
	return b, err
}

// errPinOutOfRange refuses a read no header table could need: an offset
// past what a file can hold, or more than MaxHeaderTableSize bytes.
var errPinOutOfRange = errors.New("elf header read out of range")

// unpin drops the copies once elf.NewFile has read the headers.
func (p *pinnedReader) unpin() { p.pinned = nil }

// elfHeaders is what elf.NewFile reads from the file header, with the
// extended counts of section 0 applied.
type elfHeaders struct {
	order               binary.ByteOrder
	class               elf.Class
	phentsize, phnum    uint64
	shoff               uint64
	shentsize, shnum    uint64
	shstrndx            uint64
	wantShentsize       uint64
	wantSection0Entsize uint64
}

// checkHeaders refuses headers that would make elf.NewFile allocate or copy
// past the caps. Headers elf.NewFile rejects as malformed pass: it reports
// them itself before it allocates for them.
func checkHeaders(p *pinnedReader) error {
	h, ok, err := readFileHeader(p)
	if err != nil || !ok {
		return err
	}
	if h.shnum > MaxSectionCount || h.phnum > MaxProgramCount ||
		h.phnum*h.phentsize > MaxHeaderTableSize || h.shnum*h.shentsize > MaxHeaderTableSize {
		return ErrHeadersTooCostly
	}
	if h.shnum == 0 || h.shstrndx == 0 || h.shstrndx >= h.shnum || h.shentsize < h.wantShentsize {
		return nil
	}
	table, err := p.pin(h.shoff, h.shnum*h.shentsize)
	if err != nil {
		return nil
	}
	return checkSectionNames(p, h, table)
}

// readFileHeader reads the file header, and section 0 when it holds the
// extended counts, the way elf.NewFile does. ok is false for a file
// elf.NewFile will reject before it allocates anything.
func readFileHeader(p *pinnedReader) (elfHeaders, bool, error) {
	var h elfHeaders
	ident, err := p.pin(0, elf.EI_NIDENT)
	if err != nil || string(ident[:4]) != elf.ELFMAG {
		return h, false, nil
	}
	h.class = elf.Class(ident[elf.EI_CLASS])
	switch elf.Data(ident[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		h.order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		h.order = binary.BigEndian
	default:
		return h, false, nil
	}
	var phnum, shnum uint64
	switch h.class {
	case elf.ELFCLASS32:
		hdr, err := p.pin(elf.EI_NIDENT, 52-elf.EI_NIDENT)
		if err != nil {
			return h, false, nil
		}
		h.shoff = uint64(h.order.Uint32(hdr[32-elf.EI_NIDENT:]))
		h.phentsize, phnum = uint64(h.order.Uint16(hdr[42-elf.EI_NIDENT:])), uint64(h.order.Uint16(hdr[44-elf.EI_NIDENT:]))
		h.shentsize, shnum = uint64(h.order.Uint16(hdr[46-elf.EI_NIDENT:])), uint64(h.order.Uint16(hdr[48-elf.EI_NIDENT:]))
		h.shstrndx = uint64(h.order.Uint16(hdr[50-elf.EI_NIDENT:]))
		h.wantShentsize, h.wantSection0Entsize = 40, 40
	case elf.ELFCLASS64:
		hdr, err := p.pin(elf.EI_NIDENT, 64-elf.EI_NIDENT)
		if err != nil {
			return h, false, nil
		}
		h.shoff = h.order.Uint64(hdr[40-elf.EI_NIDENT:])
		h.phentsize, phnum = uint64(h.order.Uint16(hdr[54-elf.EI_NIDENT:])), uint64(h.order.Uint16(hdr[56-elf.EI_NIDENT:]))
		h.shentsize, shnum = uint64(h.order.Uint16(hdr[58-elf.EI_NIDENT:])), uint64(h.order.Uint16(hdr[60-elf.EI_NIDENT:]))
		h.shstrndx = uint64(h.order.Uint16(hdr[62-elf.EI_NIDENT:]))
		h.wantShentsize, h.wantSection0Entsize = 64, 64
	default:
		return h, false, nil
	}
	h.phnum, h.shnum = phnum, shnum
	if h.shoff > math.MaxInt64 || (h.shoff == 0 && shnum != 0) {
		return h, false, nil
	}
	if h.shoff == 0 || (shnum != 0 && phnum != pnXnum) {
		return h, true, nil
	}
	return readSection0(p, h)
}

// pnXnum is the e_phnum that moves the program header count to section 0.
const pnXnum = 0xffff

// readSection0 applies the counts section 0 holds when the file header's
// fields are too narrow for them.
func readSection0(p *pinnedReader, h elfHeaders) (elfHeaders, bool, error) {
	sec, err := p.pin(h.shoff, h.wantSection0Entsize)
	if err != nil {
		return h, false, nil
	}
	var typ, link, info uint32
	var size uint64
	if h.class == elf.ELFCLASS32 {
		typ, size = h.order.Uint32(sec[4:]), uint64(h.order.Uint32(sec[20:]))
		link, info = h.order.Uint32(sec[24:]), h.order.Uint32(sec[28:])
	} else {
		typ, size = h.order.Uint32(sec[4:]), h.order.Uint64(sec[32:])
		link, info = h.order.Uint32(sec[40:]), h.order.Uint32(sec[44:])
	}
	if elf.SectionType(typ) != elf.SHT_NULL {
		return h, false, nil
	}
	if h.shnum == 0 {
		h.shnum = size
	}
	if h.phnum == pnXnum {
		h.phnum = uint64(info)
	}
	if h.shstrndx == uint64(elf.SHN_XINDEX) {
		h.shstrndx = uint64(link)
	}
	return h, true, nil
}

// checkSectionNames refuses a section name table elf.NewFile would inflate,
// or whose names, copied once per section header, total more than
// MaxSectionNameBytes.
func checkSectionNames(p *pinnedReader, h elfHeaders, table []byte) error {
	strHeader := table[h.shstrndx*h.shentsize:]
	var typ uint32
	var flags, off, size uint64
	if h.class == elf.ELFCLASS32 {
		typ, flags = h.order.Uint32(strHeader[4:]), uint64(h.order.Uint32(strHeader[8:]))
		off, size = uint64(h.order.Uint32(strHeader[16:])), uint64(h.order.Uint32(strHeader[20:]))
	} else {
		typ, flags = h.order.Uint32(strHeader[4:]), h.order.Uint64(strHeader[8:])
		off, size = h.order.Uint64(strHeader[24:]), h.order.Uint64(strHeader[32:])
	}
	if elf.SectionType(typ) != elf.SHT_STRTAB {
		return nil
	}
	if flags&uint64(elf.SHF_COMPRESSED) != 0 || size > MaxSectionNameTableSize {
		return ErrHeadersTooCostly
	}
	names, err := p.pin(off, size)
	if err != nil {
		return nil
	}
	offsets := make([]uint32, h.shnum)
	for i := range offsets {
		offsets[i] = h.order.Uint32(table[uint64(i)*h.shentsize:])
	}
	if total, ok := copiedNameBytes(names, offsets); ok && total > MaxSectionNameBytes {
		return ErrHeadersTooCostly
	}
	return nil
}

// copiedNameBytes returns how many bytes copying the NUL-terminated string at
// each of offsets out of names costs, counting an offset once per
// occurrence.
func copiedNameBytes(names []byte, offsets []uint32) (total uint64, ok bool) {
	slices.Sort(offsets)
	nul := -1
	for _, o := range offsets {
		start := int(o)
		if start >= len(names) {
			return 0, false
		}
		if nul < start {
			i := bytes.IndexByte(names[start:], 0)
			if i < 0 {
				return 0, false
			}
			nul = start + i
		}
		total += safeconv.IntToUint64(nul - start)
	}
	return total, true
}
