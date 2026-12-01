package procfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCmdline(t *testing.T, base, pid string, cmdline []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(base, pid), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, pid, "cmdline"), cmdline, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestArgv0IsTheFirstArgument(t *testing.T) {
	dir := t.TempDir()
	writeCmdline(t, dir, "10", []byte("/usr/bin/server\x00--port\x008080\x00"))
	withProcBase(t, dir)

	if got, ok := Argv0("10"); !ok || got != "/usr/bin/server" {
		t.Fatalf("Argv0 = %q, %v", got, ok)
	}
}

func TestArgv0OfARewrittenCmdlineWithoutANULIsAllOfIt(t *testing.T) {
	dir := t.TempDir()
	writeCmdline(t, dir, "10", []byte("nginx: worker process"))
	withProcBase(t, dir)

	if got, ok := Argv0("10"); !ok || got != "nginx: worker process" {
		t.Fatalf("Argv0 = %q, %v", got, ok)
	}
}

func TestArgv0AsLongAsAPathIsKept(t *testing.T) {
	dir := t.TempDir()
	longest := "/" + strings.Repeat("a", MaxArgv0Bytes-1)
	writeCmdline(t, dir, "10", []byte(longest+"\x00arg\x00"))
	writeCmdline(t, dir, "11", []byte(longest))
	withProcBase(t, dir)

	for _, pid := range []string{"10", "11"} {
		if got, ok := Argv0(pid); !ok || got != longest {
			t.Errorf("pid %s: Argv0 kept %d bytes, %v; want all %d", pid, len(got), ok, MaxArgv0Bytes)
		}
	}
}

func TestArgv0LongerThanAnyPathIsAbsent(t *testing.T) {
	dir := t.TempDir()
	writeCmdline(t, dir, "10", []byte(strings.Repeat("A", MaxArgv0Bytes+1)+"\x00"))
	writeCmdline(t, dir, "11", []byte(strings.Repeat("A", 131071)+"\x00x\x00"))
	writeCmdline(t, dir, "12", []byte(strings.Repeat("A", 2<<20)))
	withProcBase(t, dir)

	for _, pid := range []string{"10", "11", "12"} {
		if got, ok := Argv0(pid); ok || got != "" {
			t.Errorf("pid %s: Argv0 returned %d bytes, %v; a name longer than any path must not be read", pid, len(got), ok)
		}
	}
}

func TestArgv0IsAbsentWithoutACmdline(t *testing.T) {
	dir := t.TempDir()
	writeCmdline(t, dir, "10", nil)
	writeCmdline(t, dir, "11", []byte("\x00ghost\x00"))
	if err := os.MkdirAll(filepath.Join(dir, "12", "cmdline"), 0o750); err != nil {
		t.Fatal(err)
	}
	withProcBase(t, dir)

	for _, pid := range []string{"10", "11", "12", "13"} {
		if got, ok := Argv0(pid); ok || got != "" {
			t.Errorf("pid %s: Argv0 = %q, %v; want absent", pid, got, ok)
		}
	}
}

func TestArgv0IsAbsentWithoutAProcRoot(t *testing.T) {
	withProcBase(t, filepath.Join(t.TempDir(), "missing"))

	if got, ok := Argv0("1"); ok || got != "" {
		t.Errorf("Argv0 = %q, %v without a procfs root", got, ok)
	}
}
