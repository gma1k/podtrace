package safeelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// Bounds on reading a Go executable's toolchain version. debug/buildinfo
// reads a length-prefixed string up to the size of whichever program header
// holds it, of any type, so a hostile header and length make it allocate
// gigabytes from a sparse file. A real version string is under 100 bytes and
// the header sits at the start of .go.buildinfo.
const (
	maxGoBuildInfoPrefix = 64 << 10

	MaxGoVersionLength = 256

	MaxGoModInfoLength = 1 << 20

	goBuildInfoHeaderSize = 32
	goBuildInfoAlign      = 16
)

var goBuildInfoMagic = []byte("\xff Go buildinf:")

// GoVersion returns the Go toolchain version recorded in f's .go.buildinfo
// section, such as "go1.26.2".
func GoVersion(f *elf.File) (string, bool) {
	version, _, ok := goBuildInfo(f, false)
	return version, ok
}

// GoModuleVersion returns the version of module path that f was built with,
// as its build information records it.
func GoModuleVersion(f *elf.File, path string) (string, bool) {
	_, modinfo, ok := goBuildInfo(f, true)
	if !ok {
		return "", false
	}
	return moduleVersion(modinfo, path)
}

// goBuildInfo returns the toolchain version and, when withModules is set,
// the module list from f's .go.buildinfo section.
func goBuildInfo(f *elf.File, withModules bool) (version, modinfo string, ok bool) {
	sec := f.Section(".go.buildinfo")
	if sec == nil {
		return "", "", false
	}
	prefix := uint64(maxGoBuildInfoPrefix)
	if withModules {
		prefix += MaxGoModInfoLength
	}
	data, err := SectionPrefix(sec, prefix)
	if err != nil {
		return "", "", false
	}
	start, ok := goBuildInfoHeader(data, sec.Addr)
	if !ok {
		return "", "", false
	}
	header := data[start : start+goBuildInfoHeaderSize]
	const (
		ptrSizeOffset  = 14
		flagsOffset    = 15
		versionPointer = 16
		bigEndianFlag  = 0x1
		inlineFlag     = 0x2
	)
	flags := header[flagsOffset]
	if flags&inlineFlag != 0 {
		rest := data[start+goBuildInfoHeaderSize:]
		version, n, ok := inlineString(rest, MaxGoVersionLength)
		if !ok || !withModules {
			return version, "", ok
		}
		modinfo, _, ok = inlineString(rest[n:], MaxGoModInfoLength)
		return version, modinfo, ok
	}
	var order binary.ByteOrder = binary.LittleEndian
	if flags&bigEndianFlag != 0 {
		order = binary.BigEndian
	}
	ptrSize := int(header[ptrSizeOffset])
	if ptrSize != 4 && ptrSize != 8 {
		return "", "", false
	}
	version, ok = pointedString(f, order, ptrSize, readPointer(header[versionPointer:], order, ptrSize), MaxGoVersionLength)
	if !ok || !withModules {
		return version, "", ok
	}
	modinfo, ok = pointedString(f, order, ptrSize, readPointer(header[versionPointer+ptrSize:], order, ptrSize), MaxGoModInfoLength)
	return version, modinfo, ok
}

// moduleVersion finds path among the dep lines of a module list, taking the
// replacement line that follows a replaced module.
func moduleVersion(modinfo, path string) (string, bool) {
	lines := strings.Split(modinfo, "\n")
	for i, line := range lines {
		fields := strings.Split(line, "\t")
		if len(fields) < 3 || fields[0] != "dep" || fields[1] != path {
			continue
		}
		version := fields[2]
		if i+1 < len(lines) {
			if repl := strings.Split(lines[i+1], "\t"); len(repl) >= 3 && repl[0] == "=>" {
				version = repl[2]
			}
		}
		return version, version != ""
	}
	return "", false
}

// goBuildInfoHeader returns where the build info header starts in data: the
// first occurrence of the magic at an aligned address with a whole header
// after it.
func goBuildInfoHeader(data []byte, addr uint64) (int, bool) {
	for at := 0; at+goBuildInfoHeaderSize <= len(data); {
		i := bytes.Index(data[at:], goBuildInfoMagic)
		if i < 0 {
			return 0, false
		}
		at += i
		if (addr+uint64(at))%goBuildInfoAlign == 0 {
			return at, at+goBuildInfoHeaderSize <= len(data)
		}
		at++
	}
	return 0, false
}

// inlineString decodes one of the varint-prefixed strings that Go 1.18 and
// later store right after the header, and returns how many bytes it took.
func inlineString(b []byte, maxLen uint64) (string, int, bool) {
	length, n := binary.Uvarint(b)
	if n <= 0 || length == 0 || length > maxLen || length > safeconv.IntToUint64(len(b)-n) {
		return "", 0, false
	}
	end := n + safeconv.Uint64ToInt(length)
	return string(b[n:end]), end, true
}

func readPointer(b []byte, order binary.ByteOrder, ptrSize int) uint64 {
	if ptrSize == 4 {
		return uint64(order.Uint32(b))
	}
	return order.Uint64(b)
}

// pointedString follows a pointer to a Go string header, as Go 1.17 and
// earlier store them in the header, reading both the header and the string
// from loadable segments.
func pointedString(f *elf.File, order binary.ByteOrder, ptrSize int, addr, maxLen uint64) (string, bool) {
	hdr, ok := loadedBytes(f, addr, safeconv.IntToUint64(2*ptrSize))
	if !ok {
		return "", false
	}
	dataAddr := readPointer(hdr, order, ptrSize)
	length := readPointer(hdr[ptrSize:], order, ptrSize)
	if length == 0 || length > maxLen {
		return "", false
	}
	b, ok := loadedBytes(f, dataAddr, length)
	if !ok {
		return "", false
	}
	return string(b), true
}

// loadedBytes reads n bytes at virtual address addr from the PT_LOAD segment
// that holds all of them in the file.
func loadedBytes(f *elf.File, addr, n uint64) ([]byte, bool) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || addr < p.Vaddr || addr-p.Vaddr > p.Filesz || n > p.Filesz-(addr-p.Vaddr) {
			continue
		}
		b := make([]byte, n)
		if _, err := p.ReadAt(b, safeconv.Uint64ToInt64(addr-p.Vaddr)); err != nil {
			return nil, false
		}
		return b, true
	}
	return nil, false
}
