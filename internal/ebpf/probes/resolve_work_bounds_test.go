package probes

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func deepDirectory(t *testing.T, root string, depth int) string {
	t.Helper()
	rel := strings.Repeat("a/", depth) + "libssl.so.3"
	writeFile(t, filepath.Join(root, rel))
	return "/" + rel
}

func TestAPathWithinTheStepCapResolves(t *testing.T) {
	root := t.TempDir()
	path := deepDirectory(t, root, maxResolveSteps-1)
	got, ok := resolveWithinRoot(root, path)
	if !ok || got != path {
		t.Fatalf("resolveWithinRoot = %q, %v; want %q", got, ok, path)
	}
	if file := fileWithinRoot(root, path); file != filepath.Join(root, path) {
		t.Fatalf("fileWithinRoot = %q", file)
	}
}

func TestAPathDeeperThanTheStepCapIsRefused(t *testing.T) {
	root := t.TempDir()
	path := deepDirectory(t, root, maxResolveSteps)
	if got, ok := resolveWithinRoot(root, path); ok {
		t.Fatalf("resolved %d segments to %q", maxResolveSteps+1, got)
	}
}

func TestSymlinkExpansionsCountTowardsTheStepCap(t *testing.T) {
	root := t.TempDir()
	deep := strings.Repeat("b/", 60)
	writeFile(t, filepath.Join(root, deep, "libssl.so.3"))
	symlink(t, "/"+deep, filepath.Join(root, deep, "again"))
	path := "/" + deep + strings.Repeat("again/", 4) + "libssl.so.3"
	if got, ok := resolveWithinRoot(root, path); ok {
		t.Fatalf("resolved %q although its links expand past %d steps", got, maxResolveSteps)
	}
	if got, ok := resolveWithinRoot(root, "/"+deep+"again/libssl.so.3"); !ok || got != "/"+deep+"libssl.so.3" {
		t.Fatalf("one expansion = %q, %v", got, ok)
	}
}

func TestResolutionFollowsRelativeLinksAndStopsAtMissingNames(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "usr/lib/x/libssl.so.3"))
	symlink(t, "x/libssl.so.3", filepath.Join(root, "usr/lib/libssl.so"))
	symlink(t, "../usr/lib", filepath.Join(root, "lib/link"))
	if got, ok := resolveWithinRoot(root, "/lib/link/libssl.so"); !ok || got != "/usr/lib/x/libssl.so.3" {
		t.Fatalf("resolveWithinRoot = %q, %v", got, ok)
	}
	for _, missing := range []string{"/usr/missing/libssl.so", "/usr/lib/x/libssl.so.3/more", "/usr/lib/absent"} {
		if got, ok := resolveWithinRoot(root, missing); ok {
			t.Errorf("%s resolved to %q", missing, got)
		}
	}
	if _, ok := resolveWithinRoot(filepath.Join(root, "no-root"), "/usr"); ok {
		t.Error("resolved inside a root that does not exist")
	}
}

func TestOneMapsScanResolvesAtMostTheMappingCap(t *testing.T) {
	f := newFakeProc(t, 41020)
	var b strings.Builder
	for i := range maxMappingsResolved + 50 {
		path := fmt.Sprintf("/ssl/lib%d.so", i)
		f.writeContainerFile(t, path, "LIB")
		fmt.Fprintf(&b, "%x-%x r-xp 00000000 08:01 %d %s\n", 0x1000*i, 0x1000*i+0x1000, 1000+i, path)
	}
	f.writeMaps(t, b.String())
	if got := mappedFilesMatching(f.pid, []string{"ssl"}); len(got) != maxMappingsResolved {
		t.Fatalf("resolved %d mappings, want the cap of %d", len(got), maxMappingsResolved)
	}
}

func TestTheGoBinaryMapsScanResolvesAtMostTheMappingCap(t *testing.T) {
	f := newFakeProc(t, 41021)
	var b strings.Builder
	for i := range maxMappingsResolved + 1 {
		fmt.Fprintf(&b, "%x-%x r-xp 00000000 08:01 %d /missing/bin%d\n", 0x1000*i, 0x1000*i+0x1000, 2000+i, i)
	}
	f.writeContainerFile(t, "/app/server", "BIN")
	fmt.Fprintf(&b, "7fff0000-7fff1000 r-xp 00000000 08:01 9 /app/server\n")
	f.writeMaps(t, b.String())
	if err := os.MkdirAll(filepath.Join(f.procBase, fmt.Sprint(f.pid)), 0o750); err != nil {
		t.Fatal(err)
	}
	if got := findGoBinaryViaProcessMaps(f.pid); got != "" {
		t.Fatalf("found %q after the scan's resolution cap", got)
	}
}
