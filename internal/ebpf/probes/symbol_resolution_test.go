//go:build linux

package probes

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/maphash"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/safeconv"
)

func openSyntheticExecutable(t *testing.T, pid uint32, sections []testSection) *executable {
	t.Helper()
	syntheticProc(t, pid, sections)
	exe, err := openExecutable(filepath.Join(config.ProcBasePath, fmt.Sprint(pid), "exe"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exe.Close() })
	return exe
}

func textFileOffset(t *testing.T, exe *executable) uint64 {
	t.Helper()
	f, err := elf.Open(exe.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return f.Section(".text").Offset
}

func TestSymbolsResolveToTheFileOffsetsCiliumWouldAttachAt(t *testing.T) {
	exe := openSyntheticExecutable(t, 4310, loadableRustSections("first", "second"))
	text := textFileOffset(t, exe)
	opts, err := exe.symbolOptions("second", &link.UprobeOptions{Offset: 4, Cookie: 9})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Address != text+16 || opts.Offset != 4 || opts.Cookie != 9 {
		t.Fatalf("options %+v, want address %#x with the caller's offset and cookie", opts, text+16)
	}
	if opts, err = exe.symbolOptions("first", nil); err != nil || opts.Address != text {
		t.Fatalf("first = %+v, %v", opts, err)
	}
}

func TestSymbolOptionsRefuseWhatCiliumRefuses(t *testing.T) {
	exe := openSyntheticExecutable(t, 4311, loadableRustSections("defined"))
	exe.loadSymbols()
	exe.symbols["imported"] = resolvedSymbol{}
	if _, err := exe.symbolOptions("absent", nil); !errors.Is(err, link.ErrNoSymbol) {
		t.Errorf("an unknown symbol: %v", err)
	}
	if _, err := exe.symbolOptions("imported", nil); !errors.Is(err, ebpf.ErrNotSupported) {
		t.Errorf("a library call: %v", err)
	}
	if _, err := exe.symbolOptions("defined", &link.UprobeOptions{Offset: 16}); err == nil {
		t.Error("an offset past the end of the symbol was accepted")
	}
}

func TestAFileWithoutAnExecutableSegmentKeepsSymbolValues(t *testing.T) {
	exe := openSyntheticExecutable(t, 4312, rustLikeSections("main.main"))
	opts, err := exe.symbolOptions("main.main", nil)
	if err != nil || opts.Address != testTextVA {
		t.Fatalf("options %+v, %v; want the symbol's value %#x", opts, err, testTextVA)
	}
}

func TestAttachByNameFailsOnAnUnknownSymbolBeforeCilium(t *testing.T) {
	exe := openSyntheticExecutable(t, 4313, loadableRustSections("handler"))
	_, err := attachToExecutable(exe, "absent", &ebpf.Program{}, nil, false)
	if !errors.Is(err, link.ErrNoSymbol) {
		t.Fatalf("attach = %v, want link.ErrNoSymbol from podtrace's own resolution", err)
	}
}

func writeSectionNameBomb(t *testing.T, pid uint32, sections, run int) {
	t.Helper()
	secs := make([]testSection, 0, sections+1)
	for range sections {
		secs = append(secs, testSection{name: "x", typ: shtProgbits, data: []byte{1}})
	}
	syntheticProc(t, pid, append(secs, testSection{name: strings.Repeat("A", run), typ: shtProgbits}))
	var raw []byte
	patchFile(t, filepath.Join(config.ProcBasePath, fmt.Sprint(pid), "exe"), func(b []byte) {
		le := binary.LittleEndian
		shoff := safeconv.Uint64ToInt(le.Uint64(b[40:]))
		runAt := le.Uint32(b[shoff+(sections+1)*64:])
		for i := 1; i <= sections; i++ {
			le.PutUint32(b[shoff+i*64:], runAt+safeconv.IntToUint32(i))
		}
		raw = b
	})
	if _, err := elf.NewFile(bytes.NewReader(raw)); err != nil {
		t.Fatalf("the fixture is not an ELF debug/elf accepts: %v", err)
	}
}

func TestAFileWhoseHeadersAreTooCostlyIsNotParsed(t *testing.T) {
	const pid = 4314
	writeSectionNameBomb(t, pid, 600, 4096)
	exe, err := openExecutable(filepath.Join(config.ProcBasePath, fmt.Sprint(pid), "exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exe.Close() }()
	if exe.id.buildID != "" {
		t.Errorf("build-id %q read from headers too costly to parse", exe.id.buildID)
	}
	if !exe.symbolTablesUnsafe() {
		t.Fatal("symbols were resolved in a file whose headers are too costly to parse")
	}
	if _, err := exe.Uprobe("x", &ebpf.Program{}, nil); !errors.Is(err, errSymbolTablesTooLarge) {
		t.Fatalf("attach by name = %v, want errSymbolTablesTooLarge", err)
	}
	if _, err := exe.symbolOptions("x", nil); !errors.Is(err, errSymbolTablesTooLarge) {
		t.Fatalf("symbolOptions = %v, want errSymbolTablesTooLarge", err)
	}
}

func TestTheDebugLinkChecksumIsReadOncePerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.debug")
	content := []byte("debug file contents")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cache := &crcCache{sums: map[goBinaryKey]uint32{}}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.Open(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	fi, err := raw.Stat()
	if err != nil {
		t.Fatal(err)
	}
	sum, ok := cache.sum(raw, fi)
	if !ok || sum != crc32.ChecksumIEEE(content) || len(cache.sums) != 1 {
		t.Fatalf("sum %x ok %v cached %d", sum, ok, len(cache.sums))
	}
	key, _ := goBinaryKeyOf(fi)
	cache.sums[key] = 0x1234
	if again, _ := cache.sum(raw, fi); again != 0x1234 {
		t.Fatalf("the second check read the file again: %x", again)
	}
}

func TestTheDebugLinkChecksumCacheForgetsItsOldestFile(t *testing.T) {
	cache := &crcCache{sums: map[goBinaryKey]uint32{}}
	for i := range maxCachedDebugFileCRCs + 1 {
		cache.remember(goBinaryKey{ino: uint64(i) + 1}, uint32(i))
	}
	if len(cache.sums) != maxCachedDebugFileCRCs || len(cache.order) != maxCachedDebugFileCRCs {
		t.Fatalf("%d sums %d in order, want the cap", len(cache.sums), len(cache.order))
	}
	if _, kept := cache.sums[goBinaryKey{ino: 1}]; kept {
		t.Error("the oldest checksum was kept")
	}
	cache.remember(goBinaryKey{ino: 2}, 7)
	if cache.sums[goBinaryKey{ino: 2}] != 1 || len(cache.order) != maxCachedDebugFileCRCs {
		t.Error("remembering a file twice replaced its checksum or its place")
	}
}

func TestUSDTCookiesDependOnTheAgentsSeed(t *testing.T) {
	exe := &executable{id: fileID{ino: 7, size: 100, buildID: "abcd"}, shared: true}
	before := usdtCookie(exe, 0x40)
	orig := usdtCookieSeed
	t.Cleanup(func() { usdtCookieSeed = orig })
	usdtCookieSeed = maphash.MakeSeed()
	if usdtCookie(exe, 0x40) == before {
		t.Fatal("a cookie does not depend on the seed, so a pod can compute it")
	}
	if before&(1<<63) != 0 {
		t.Error("a shared cookie has the bit that marks a file of its own")
	}
}

func TestAFileThatIsNotELFIsNotOpenedWithinARoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "script"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := openELFWithinRoot(root, "/script"); err == nil {
		_ = f.Close()
		t.Fatal("a script opened as an ELF")
	}
}

func TestAMissingGoBinaryHoldsNothing(t *testing.T) {
	var b *goBinary
	if b.bytes() != 0 {
		t.Error("a missing binary holds bytes")
	}
}

type changingSymbolTable struct {
	data      []byte
	symtabOff int64
	reads     int
}

func (c *changingSymbolTable) ReadAt(p []byte, off int64) (int, error) {
	if off == c.symtabOff {
		if c.reads++; c.reads > 1 {
			return 0, errors.New("the symbol table changed")
		}
	}
	return bytes.NewReader(c.data).ReadAt(p, off)
}

func TestASymbolTableThatChangesAfterTheCapCheckFailsTheResolution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exe")
	writeTestELF(t, path, loadableRustSections("handler"))
	data := readFileIn(t, path)
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r := &changingSymbolTable{data: data, symtabOff: safeconv.Uint64ToInt64(f.Section(".symtab").Offset)}
	if syms, unsafe, err := functionSymbols(r); err == nil || unsafe || syms != nil {
		t.Fatalf("functionSymbols = %v, %v, %v; want the read error", syms, unsafe, err)
	}
	if r.reads != 2 {
		t.Fatalf("the symbol table was read %d times, want once by the cap check and once by the walk", r.reads)
	}
}
