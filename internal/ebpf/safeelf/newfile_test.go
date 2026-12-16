package safeelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/safeconv"
)

type elf64 struct {
	buf []byte
}

func newELF64(secs ...rawSection) *elf64 {
	return &elf64{buf: buildELF(elf.ELFCLASS64, secs)}
}

func (e *elf64) shoff() int {
	return offset(binary.LittleEndian.Uint64(e.buf[40:]))
}

func (e *elf64) shnum() int { return int(binary.LittleEndian.Uint16(e.buf[60:])) }

func (e *elf64) section(i int) []byte { return e.buf[e.shoff()+i*64:] }

func (e *elf64) shstrtab() []byte { return e.section(e.shnum() - 1) }

func (e *elf64) setU16(at int, v uint16) { binary.LittleEndian.PutUint16(e.buf[at:], v) }

func dummySections(n int, name string) []rawSection {
	secs := make([]rawSection, n)
	for i := range secs {
		secs[i] = rawSection{name: name, typ: elf.SHT_PROGBITS, data: []byte{1}}
	}
	return secs
}

func nameBomb(sections, run int) []byte {
	e := newELF64(append(dummySections(sections, "x"), rawSection{name: strings.Repeat("A", run), typ: elf.SHT_PROGBITS})...)
	le := binary.LittleEndian
	runAt := le.Uint32(e.section(sections + 1)[0:])
	for i := 1; i <= sections; i++ {
		le.PutUint32(e.section(i)[0:], runAt+u32(length(i)))
	}
	return e.buf
}

func readFileIn(t *testing.T, path string) []byte {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNewFileParsesWhatElfNewFileParses(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw := readFileIn(t, exe)
	want, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sections) != len(want.Sections) || len(got.Progs) != len(want.Progs) {
		t.Fatalf("%d sections %d programs, want %d and %d", len(got.Sections), len(got.Progs), len(want.Sections), len(want.Progs))
	}
	for i := range want.Sections {
		if got.Sections[i].SectionHeader != want.Sections[i].SectionHeader {
			t.Fatalf("section %d = %+v, want %+v", i, got.Sections[i].SectionHeader, want.Sections[i].SectionHeader)
		}
	}
}

func TestSectionNamesCopiedPastTheCapAreRefused(t *testing.T) {
	bomb := nameBomb(600, 4096)
	if _, err := elf.NewFile(bytes.NewReader(bomb)); err != nil {
		t.Fatalf("the fixture is not a valid ELF to debug/elf: %v", err)
	}
	if _, err := NewFile(bytes.NewReader(bomb)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("NewFile = %v, want ErrHeadersTooCostly", err)
	}
	if _, err := NewFile(bytes.NewReader(nameBomb(10, 4096))); err != nil {
		t.Fatalf("names within the cap were refused: %v", err)
	}
}

func TestAnExtendedSectionCountPastTheCapIsRefused(t *testing.T) {
	e := newELF64(rawSection{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}})
	e.setU16(60, 0)
	binary.LittleEndian.PutUint64(e.section(0)[32:], MaxSectionCount+1)
	if _, err := NewFile(bytes.NewReader(e.buf)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("NewFile = %v, want ErrHeadersTooCostly", err)
	}
	binary.LittleEndian.PutUint64(e.section(0)[32:], MaxSectionCount)
	if _, err := NewFile(bytes.NewReader(e.buf)); err == nil || errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("NewFile = %v, want debug/elf to report the headers it cannot read", err)
	}
}

func TestAnExtendedProgramCountPastTheCapIsRefused(t *testing.T) {
	e := newELF64(rawSection{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}})
	e.setU16(54, 56)
	e.setU16(56, pnXnum)
	binary.LittleEndian.PutUint32(e.section(0)[44:], MaxProgramCount+1)
	if _, err := NewFile(bytes.NewReader(e.buf)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("NewFile = %v, want ErrHeadersTooCostly", err)
	}
}

func TestHeaderTablesPastTheCapAreRefused(t *testing.T) {
	e := newELF64(dummySections(100, "x")...)
	e.setU16(58, 0xffff)
	if _, err := NewFile(bytes.NewReader(e.buf)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("NewFile = %v, want ErrHeadersTooCostly", err)
	}
}

func TestACompressedOrOversizedSectionNameTableIsRefused(t *testing.T) {
	for name, patch := range map[string]func(h []byte){
		"compressed": func(h []byte) { binary.LittleEndian.PutUint64(h[8:], uint64(elf.SHF_COMPRESSED)) },
		"oversized":  func(h []byte) { binary.LittleEndian.PutUint64(h[32:], MaxSectionNameTableSize+1) },
	} {
		e := newELF64(rawSection{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}})
		patch(e.shstrtab())
		if _, err := NewFile(bytes.NewReader(e.buf)); !errors.Is(err, ErrHeadersTooCostly) {
			t.Errorf("%s: NewFile = %v, want ErrHeadersTooCostly", name, err)
		}
	}
}

func TestMalformedHeadersAreLeftToDebugElf(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":     nil,
		"not elf":   []byte("#!/bin/sh\necho hi\n"),
		"truncated": newELF64().buf[:30],
	} {
		if _, err := NewFile(bytes.NewReader(data)); err == nil || errors.Is(err, ErrHeadersTooCostly) {
			t.Errorf("%s: NewFile = %v, want debug/elf's own error", name, err)
		}
	}
}

type rewritingReader struct {
	data, later []byte
	after       int
	reads       int
}

func (r *rewritingReader) ReadAt(b []byte, off int64) (int, error) {
	r.reads++
	src := r.data
	if r.after > 0 && r.reads > r.after {
		src = r.later
	}
	if off >= int64(len(src)) {
		return 0, os.ErrNotExist
	}
	return copy(b, src[off:]), nil
}

func TestHeadersRewrittenAfterTheCheckAreNotParsed(t *testing.T) {
	good := newELF64(append(dummySections(600, "x"), rawSection{name: strings.Repeat("A", 4096), typ: elf.SHT_PROGBITS})...).buf
	evil := nameBomb(600, 4096)
	if len(evil) != len(good) {
		t.Fatal("the two images differ in layout")
	}
	counter := &rewritingReader{data: good}
	if err := checkHeaders(&pinnedReader{r: counter}); err != nil {
		t.Fatal(err)
	}
	f, err := NewFile(&rewritingReader{data: good, later: evil, after: counter.reads})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Sections[1:601] {
		if s.Name != "x" {
			t.Fatalf("section named %d bytes long, want the names the check approved", len(s.Name))
		}
	}
}

func TestPinnedBytesWinOverTheFileAtEveryOverlap(t *testing.T) {
	p := &pinnedReader{r: bytes.NewReader([]byte("0123456789"))}
	p.pinned = []pinnedRange{{off: 2, data: []byte("ab")}, {off: 7, data: []byte("xyz")}}
	b := make([]byte, 10)
	if n, _ := p.ReadAt(b, 0); n != 10 || string(b) != "01ab456xyz" {
		t.Fatalf("read %q", b[:n])
	}
	b = make([]byte, 2)
	if n, _ := p.ReadAt(b, 8); n != 2 || string(b) != "yz" {
		t.Fatalf("read %q from inside a pinned range", b[:n])
	}
	if _, err := p.pin(9, 4); err == nil {
		t.Error("a pin past the end of the file reported no error")
	}
}

func TestAPinNoHeaderTableNeedsIsRefusedBeforeItAllocates(t *testing.T) {
	p := &pinnedReader{r: bytes.NewReader([]byte("0123456789"))}
	for _, tc := range []struct{ off, n uint64 }{
		{math.MaxInt64 + 1, 4},
		{math.MaxUint64, 4},
		{0, MaxHeaderTableSize + 1},
		{0, math.MaxUint64},
	} {
		if b, err := p.pin(tc.off, tc.n); !errors.Is(err, errPinOutOfRange) || b != nil {
			t.Errorf("pin(%#x, %#x) = %d bytes, %v; want errPinOutOfRange and nothing read", tc.off, tc.n, len(b), err)
		}
	}
	if len(p.pinned) != 0 {
		t.Errorf("a refused pin left %d pinned ranges", len(p.pinned))
	}
	if b, err := p.pin(2, 3); err != nil || string(b) != "234" {
		t.Errorf("pin(2, 3) = %q, %v; want the bytes at that offset", b, err)
	}
}

func TestCopiedNameBytesCountsEveryHeader(t *testing.T) {
	names := []byte("\x00abc\x00de\x00")
	if total, ok := copiedNameBytes(names, []uint32{1, 1, 2, 5, 0}); !ok || total != 3+3+2+2 {
		t.Fatalf("total %d ok %v", total, ok)
	}
	if _, ok := copiedNameBytes([]byte("abc"), []uint32{0}); ok {
		t.Error("an unterminated name was counted")
	}
	if _, ok := copiedNameBytes(names, []uint32{99}); ok {
		t.Error("an offset past the table was counted")
	}
}

func TestFileOfOwnsTheFileOnlyOnSuccess(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, newELF64().buf, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.Open(filepath.Base(good))
	if err != nil {
		t.Fatal(err)
	}
	f, err := FileOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Stat(); err == nil {
		t.Error("Close left the file open")
	}
	raw, err = root.Open(filepath.Base(bad))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := FileOf(raw); err == nil {
		t.Fatal("a file that is not ELF parsed")
	}
	if _, err := raw.Stat(); err != nil {
		t.Errorf("a failed parse closed the caller's file: %v", err)
	}
	var none *File
	if none.Close() != nil || (&File{}).Close() != nil {
		t.Error("closing nothing failed")
	}
}

func TestNewFileChecksThirtyTwoBitHeaders(t *testing.T) {
	secs := []rawSection{{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}}}
	raw := buildELF(elf.ELFCLASS32, secs)
	f, err := NewFile(bytes.NewReader(raw))
	if err != nil || f.Section(".a") == nil {
		t.Fatalf("a 32-bit ELF: %v", err)
	}
	le := binary.LittleEndian
	shoff := le.Uint32(raw[32:])
	le.PutUint16(raw[48:], 0)
	le.PutUint32(raw[shoff+20:], MaxSectionCount+1)
	if _, err := NewFile(bytes.NewReader(raw)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("a 32-bit extended count: %v", err)
	}
	raw = buildELF(elf.ELFCLASS32, secs)
	strHeader := raw[shoff+40*u32(2):]
	le.PutUint32(strHeader[8:], uint32(elf.SHF_COMPRESSED))
	if _, err := NewFile(bytes.NewReader(raw)); !errors.Is(err, ErrHeadersTooCostly) {
		t.Fatalf("a 32-bit compressed section name table: %v", err)
	}
}

type shortReader struct{ data []byte }

func (r shortReader) ReadAt(b []byte, off int64) (int, error) {
	if off >= int64(len(r.data)) {
		return 0, nil
	}
	return copy(b, r.data[off:]), nil
}

func TestHeadersDebugElfRejectsAreLeftToIt(t *testing.T) {
	le := binary.LittleEndian
	for name, patch := range map[string]func(e *elf64) []byte{
		"no byte order":         func(e *elf64) []byte { e.buf[elf.EI_DATA] = 0; return e.buf },
		"unknown class":         func(e *elf64) []byte { e.buf[elf.EI_CLASS] = 9; return e.buf },
		"section headers at -1": func(e *elf64) []byte { le.PutUint64(e.buf[40:], 1<<63); return e.buf },
		"section zero past the end": func(e *elf64) []byte {
			e.setU16(60, 0)
			le.PutUint64(e.buf[40:], uint64(len(e.buf))+64)
			return e.buf
		},
		"section zero not null": func(e *elf64) []byte {
			e.setU16(60, 0)
			le.PutUint32(e.section(0)[4:], uint32(elf.SHT_PROGBITS))
			return e.buf
		},
		"name table of another type": func(e *elf64) []byte {
			le.PutUint32(e.shstrtab()[4:], uint32(elf.SHT_PROGBITS))
			return e.buf
		},
		"name table at -1": func(e *elf64) []byte {
			le.PutUint64(e.shstrtab()[24:], 1<<63)
			return e.buf
		},
		"name table past the end": func(e *elf64) []byte {
			le.PutUint64(e.shstrtab()[24:], uint64(len(e.buf)))
			return e.buf
		},
		"header cut short": func(e *elf64) []byte { return e.buf[:40] },
		"name table index in section zero without an extended count": func(e *elf64) []byte {
			real := safeconv.IntToUint32(e.shnum() - 1)
			e.setU16(56, pnXnum)
			e.setU16(62, uint16(elf.SHN_XINDEX))
			le.PutUint32(e.section(0)[40:], real)
			return e.buf
		},
	} {
		data := patch(newELF64(rawSection{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}}))
		if _, err := NewFile(bytes.NewReader(data)); err == nil || errors.Is(err, ErrHeadersTooCostly) {
			t.Errorf("%s: NewFile = %v, want debug/elf's own error", name, err)
		}
	}
	data := newELF64(rawSection{name: ".a", typ: elf.SHT_PROGBITS, data: []byte{1}}).buf
	swapped := append([]byte{}, data...)
	swapped[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	if _, err := NewFile(bytes.NewReader(swapped)); err == nil {
		t.Error("a little-endian file labelled big-endian parsed")
	}
	if _, err := NewFile(bytes.NewReader(buildELF(elf.ELFCLASS32, nil)[:40])); err == nil || errors.Is(err, ErrHeadersTooCostly) {
		t.Errorf("a 32-bit header cut short: %v", err)
	}
	if _, err := NewFile(shortReader{data: data[:20]}); err == nil {
		t.Error("a short read without an error parsed")
	}
}
