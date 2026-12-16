package safeelf

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

const grpcModule = "google.golang.org/grpc"

func inlineBuildInfoWithModules(version, modinfo string) []byte {
	b := inlineBuildInfo(version)
	b = binary.AppendUvarint(b, uint64(len(modinfo)))
	return append(b, modinfo...)
}

func moduleVersionOf(t *testing.T, path string, secs ...rawSection) (string, bool) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "exe")
	if err := os.WriteFile(exe, buildELF(elf.ELFCLASS64, secs), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return GoModuleVersion(f.File, path)
}

const sampleModInfo = "0w\xaf\x0c\x92t\b\x02A\xe1\xc1\a\xe6\xd6\x18\xe6path\texample.com/server\n" +
	"mod\texample.com/server\t(devel)\t\n" +
	"dep\tgolang.org/x/net\tv0.65.0\th1:abc=\n" +
	"dep\tgoogle.golang.org/grpc\tv1.86.0\th1:def=\n" +
	"build\tGOOS=linux\n\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"

func TestGoModuleVersionReadsTheDependencyLine(t *testing.T) {
	got, ok := moduleVersionOf(t, grpcModule, buildInfoSection(inlineBuildInfoWithModules("go1.27.5", sampleModInfo)))
	if !ok || got != "v1.86.0" {
		t.Fatalf("GoModuleVersion = (%q, %v), want v1.86.0", got, ok)
	}
}

func TestGoModuleVersionTakesTheReplacement(t *testing.T) {
	modinfo := "path\tx\nmod\tx\t(devel)\t\n" +
		"dep\tgoogle.golang.org/grpc\tv1.60.0\th1:old=\n" +
		"=>\tgithub.com/fork/grpc-go\tv1.79.1\th1:new=\n"
	got, ok := moduleVersionOf(t, grpcModule, buildInfoSection(inlineBuildInfoWithModules("go1.27.5", modinfo)))
	if !ok || got != "v1.79.1" {
		t.Fatalf("GoModuleVersion = (%q, %v), want the replacement's v1.79.1", got, ok)
	}
}

func TestGoModuleVersionOfAModuleNotLinkedIn(t *testing.T) {
	if got, ok := moduleVersionOf(t, "github.com/absent/module", buildInfoSection(inlineBuildInfoWithModules("go1.27.5", sampleModInfo))); ok {
		t.Fatalf("GoModuleVersion = %q, want nothing for a module the binary does not use", got)
	}
}

func TestGoModuleVersionWithoutAModuleList(t *testing.T) {
	if got, ok := moduleVersionOf(t, grpcModule, buildInfoSection(inlineBuildInfo("go1.27.5"))); ok {
		t.Fatalf("GoModuleVersion = %q, want nothing when no module list follows the version", got)
	}
	if got, ok := moduleVersionOf(t, grpcModule, rawSection{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, addr: 0x401000, load: true, data: []byte{0xc3}}); ok {
		t.Fatalf("GoModuleVersion = %q, want nothing without build information", got)
	}
}

func TestGoModuleVersionRefusesAModuleListPastTheCap(t *testing.T) {
	b := inlineBuildInfo("go1.27.5")
	b = binary.AppendUvarint(b, MaxGoModInfoLength+1)
	b = append(b, sampleModInfo...)
	if got, ok := moduleVersionOf(t, grpcModule, buildInfoSection(b)); ok {
		t.Fatalf("GoModuleVersion = %q, want a module list claiming more than the cap refused", got)
	}
}

func TestGoModuleVersionStoredBehindPointers(t *testing.T) {
	le := binary.LittleEndian
	const versionAt, modinfoAt = rodataAddr + 32, rodataAddr + 64
	header := buildInfoHeader(8, 0, rodataAddr, le)
	le.PutUint64(header[24:], rodataAddr+16)
	rodata := stringHeader(le, 8, versionAt, 8)
	rodata = append(rodata, stringHeader(le, 8, modinfoAt, uint64(len(sampleModInfo)))...)
	rodata = append(rodata, "go1.17.3"...)
	rodata = append(rodata, make([]byte, 64-len(rodata))...)
	rodata = append(rodata, sampleModInfo...)
	got, ok := moduleVersionOf(t, grpcModule, buildInfoSection(header),
		rawSection{name: ".rodata", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, addr: rodataAddr, load: true, data: rodata})
	if !ok || got != "v1.86.0" {
		t.Fatalf("GoModuleVersion = (%q, %v), want v1.86.0 from the pointed-to module list", got, ok)
	}
}

func TestGoVersionIgnoresTheModuleList(t *testing.T) {
	b := inlineBuildInfo("go1.27.5")
	b = binary.AppendUvarint(b, MaxGoModInfoLength+1)
	if got, ok := goVersionOf(t, buildInfoSection(b)); !ok || got != "go1.27.5" {
		t.Fatalf("GoVersion = (%q, %v), want the version whatever follows it", got, ok)
	}
}
