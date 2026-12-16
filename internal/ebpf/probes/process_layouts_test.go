//go:build linux

package probes

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/config"
)

var (
	grpcNoDWARFOnce sync.Once
	grpcNoDWARFBin  string
	grpcNoDWARFErr  error
)

func grpcFixtureWithoutDWARF(t *testing.T) string {
	t.Helper()
	grpcNoDWARFOnce.Do(func() {
		if _, err := exec.LookPath("go"); err != nil {
			grpcNoDWARFErr = err
			return
		}
		dir, err := os.MkdirTemp("", "probesgrpcnodwarf")
		if err != nil {
			grpcNoDWARFErr = err
			return
		}
		cmd := exec.Command("go", "install", "-ldflags=-w", "./testdata/grpcfixture")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOBIN="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			grpcNoDWARFErr = fmt.Errorf("go build: %v\n%s", err, out)
			return
		}
		grpcNoDWARFBin = filepath.Join(dir, "grpcfixture")
	})
	if grpcNoDWARFErr != nil {
		t.Skipf("cannot build the grpc-go fixture binary without DWARF: %v", grpcNoDWARFErr)
	}
	return grpcNoDWARFBin
}

func processesRunning(t *testing.T, bin string, pids ...uint32) {
	t.Helper()
	base := t.TempDir()
	orig := config.ProcBasePath
	config.ProcBasePath = base
	t.Cleanup(func() { config.ProcBasePath = orig })
	for _, pid := range pids {
		dir := filepath.Join(base, fmt.Sprint(pid))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(bin, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
}

func stubH3Returns(t *testing.T) {
	t.Helper()
	orig := goFuncReturns
	t.Cleanup(func() { goFuncReturns = orig })
	goFuncReturns = func(_, sym string) (uint64, []uint64, bool) {
		switch sym {
		case "github.com/quic-go/quic-go/http3.(*SingleDestinationRoundTripper).RoundTrip":
			return 0x100, []uint64{0x110}, true
		case "github.com/quic-go/quic-go/http3.requestFromHeaders":
			return 0x300, []uint64{0x310}, true
		case "github.com/quic-go/quic-go/http3.parseHeaders":
			return 0x200, []uint64{0x210}, true
		}
		return 0, nil, false
	}
}

func goSectionsWithoutDWARF() []testSection {
	return append(rustLikeSections("main.main"), testSection{name: ".gopclntab", typ: shtProgbits, data: []byte{1}})
}

func h3Programs() *ebpf.Collection {
	return placeholderPrograms("uprobe_h3_roundtrip", "uprobe_h3_roundtrip_ret", "uprobe_h3_req_from_headers_ret",
		"uprobe_h3_parse_headers", "uprobe_h3_parse_headers_ret")
}

func grpcPrograms() *ebpf.Collection {
	return placeholderPrograms("uprobe_grpc_go_write_header", "uprobe_grpc_go_server_headers", "uprobe_grpc_go_client_headers")
}

func h3ReadsLayout(addr uint64) bool {
	return addr == 0x100 || addr == 0x110 || addr == 0x310
}

func TestADebugFileLayoutIsReadOnlyByTheProcessWhoseRootfsHoldsIt(t *testing.T) {
	const pid = 4291
	id := []byte{0x42, 0x91, 0x00, 0x01}
	root := strippedProcess(t, pid, id, false)
	var b dwarfBuilder
	quicServerDWARF(&b, false)
	writeTestELF(t, filepath.Join(root, "usr/lib/debug/.build-id/42/910001.debug"), []testSection{
		{name: ".note.gnu.build-id", typ: shtNote, data: buildIDNote(id)},
		{name: ".debug_abbrev", typ: shtProgbits, data: dwarfAbbreviations()},
		{name: ".debug_info", typ: shtProgbits, data: b.info()},
	})
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "h3_offsets", "h3_peer_paths_map")
	stubH3Returns(t)

	links := AttachGoHTTP3Probes(h3Programs(), pid)
	if len(links) != 5 {
		t.Fatalf("%d links, want 5", len(links))
	}
	var cookie uint64
	for _, c := range f.calls {
		if !h3ReadsLayout(c.addr) {
			if c.pid != 0 || c.cookie != 0 {
				t.Errorf("site %+v reads no layout but is not shared", c)
			}
			continue
		}
		if c.pid != pid || c.cookie == 0 || (cookie != 0 && c.cookie != cookie) {
			t.Fatalf("layout-reading site %+v, want pid %d and one cookie", c, pid)
		}
		cookie = c.cookie
	}
	paths, ok := maps["h3_peer_paths_map"].values[cookie].(h3PeerPaths)
	if !ok || paths.Server.NSteps != 3 {
		t.Fatalf("peer paths %v, want the debug file's server walk under %x", maps["h3_peer_paths_map"].values, cookie)
	}
	for _, l := range links {
		_ = l.Close()
	}
	if len(maps["h3_offsets"].values)+len(maps["h3_peer_paths_map"].values) != 0 {
		t.Fatal("the process's layout outlived its sites")
	}
}

func TestEveryProcessOfABinaryWithoutDWARFReadsItsOwnLayout(t *testing.T) {
	goLayoutProcOf(t, goSectionsWithoutDWARF(), 4292, 4293)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "h3_offsets")
	stubH3Returns(t)
	coll := h3Programs()

	first := AttachGoHTTP3Probes(coll, 4292)
	second := AttachProcessScopedProbes(coll, 4293)
	if len(first) != 5 || len(second) != 3 {
		t.Fatalf("links %d+%d, want 5 for the first process and its 3 layout sites for the second", len(first), len(second))
	}
	cookies := map[int]uint64{}
	for _, c := range f.calls {
		if !h3ReadsLayout(c.addr) {
			if c.pid != 0 {
				t.Errorf("site %+v reads no layout but is filtered", c)
			}
			continue
		}
		if c.pid != 4292 && c.pid != 4293 {
			t.Fatalf("layout-reading site %+v is not filtered to a process", c)
		}
		if prev, seen := cookies[c.pid]; seen && prev != c.cookie {
			t.Fatalf("process %d reads two layouts", c.pid)
		}
		cookies[c.pid] = c.cookie
	}
	if cookies[4292] == 0 || cookies[4292] == cookies[4293] || len(maps["h3_offsets"].values) != 2 {
		t.Fatalf("cookies %v published %v, want one layout per process", cookies, maps["h3_offsets"].values)
	}
	for _, l := range first {
		_ = l.Close()
	}
	if _, left := maps["h3_offsets"].values[cookies[4293]]; !left || len(maps["h3_offsets"].values) != 1 {
		t.Fatalf("after the first process left: %v, want only the second's layout", maps["h3_offsets"].values)
	}
	for _, l := range second {
		_ = l.Close()
	}
	if len(maps["h3_offsets"].values) != 0 {
		t.Fatal("a layout outlived its process's sites")
	}
}

func TestProcessLayoutProbesLeaveABinaryWithItsOwnDWARFToItsSharedSites(t *testing.T) {
	goLayoutProc(t, 4294)
	f := installFakeAttacher(t, nil)
	withLayoutMaps(t, "h3_offsets")
	stubH3Returns(t)
	if links := AttachGoProcessLayoutProbes(h3Programs(), 4294); len(links) != 0 || len(f.calls) != 0 {
		t.Fatalf("%d links, %d attaches for a binary whose layout sites are shared", len(links), len(f.calls))
	}
	if AttachGoProcessLayoutProbes(nil, 4294) != nil {
		t.Error("a missing collection got probes")
	}
}

func TestProcessLayoutProbesSkipABinaryWithoutQuicGoBeforeReadingItsDebugInfo(t *testing.T) {
	goLayoutProcOf(t, goSectionsWithoutDWARF(), 4295)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "h3_offsets")
	if links := AttachGoProcessLayoutProbes(h3Programs(), 4295); len(links) != 0 || len(f.calls) != 0 {
		t.Fatalf("%d links, %d attaches for a binary without quic-go", len(links), len(f.calls))
	}
	if len(maps["h3_offsets"].values) != 0 {
		t.Fatal("published a layout for a binary without quic-go")
	}
}

func TestGRPCSitesOfABinaryWithoutDWARFAreEachProcesssOwn(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4296, 4297)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "grpc_go_offsets")
	coll := grpcPrograms()

	first := AttachGoGRPCProbes(coll, 4296)
	second := AttachGoProcessLayoutProbes(coll, 4297)
	if len(first) != 3 || len(second) != 3 || len(f.calls) != 6 {
		t.Fatalf("links %d+%d calls %+v, want three sites per process", len(first), len(second), f.calls)
	}
	for i, c := range f.calls {
		want := 4296
		if i >= 3 {
			want = 4297
		}
		if c.pid != want || c.cookie == 0 {
			t.Errorf("site %+v, want it filtered to %d with a cookie", c, want)
		}
	}
	if f.calls[0].cookie == f.calls[3].cookie {
		t.Error("two processes share a layout cookie")
	}
	if len(maps["grpc_go_offsets"].values) != 0 {
		t.Errorf("published %v without framer offsets", maps["grpc_go_offsets"].values)
	}
	for _, l := range append(first, second...) {
		_ = l.Close()
	}
}

func TestGRPCProcessLayoutProbesLeaveABinaryWithItsOwnDWARFToItsSharedSites(t *testing.T) {
	processesRunning(t, grpcFixtureBinary(t), 4298)
	f := installFakeAttacher(t, nil)
	withLayoutMaps(t, "grpc_go_offsets")
	if links := attachGoGRPC(grpcPrograms(), 4298, true); len(links) != 0 || len(f.calls) != 0 {
		t.Fatalf("%d links, %d attaches for a binary whose gRPC sites are shared", len(links), len(f.calls))
	}
}

func TestThePoolWaitEntryOfABinaryWithoutDWARFFiresOnlyForItsProcess(t *testing.T) {
	_, stripped := poolFixtures(t)
	f := installFakeAttacher(t, nil)
	maps := withLayoutMaps(t, "pool_offsets")
	orig := goFuncReturns
	t.Cleanup(func() { goFuncReturns = orig })
	goFuncReturns = func(string, string) (uint64, []uint64, bool) { return 100, []uint64{110}, true }

	links := attachGoAcquireProbes(placeholderPrograms("uprobe_go_db_conn", "uprobe_go_db_conn_ret"), stripped, 7)
	if len(links) != 2 || len(f.calls) != 2 {
		t.Fatalf("links=%d calls=%+v, want the entry and one return", len(links), f.calls)
	}
	if entry := f.calls[0]; entry.pid != 7 || entry.cookie == 0 {
		t.Errorf("entry %+v, want it filtered to pid 7", entry)
	}
	if ret := f.calls[1]; ret.pid != 0 || ret.cookie != 0 {
		t.Errorf("return %+v reads no layout and should stay shared", ret)
	}
	if len(maps["pool_offsets"].values) != 0 {
		t.Errorf("published %v for a binary without DWARF", maps["pool_offsets"].values)
	}
	for _, l := range links {
		_ = l.Close()
	}
}

func TestABinaryWithItsOwnDWARFNeverReadsADebugFileLayout(t *testing.T) {
	const pid = 4299
	id := []byte{0x42, 0x99, 0x00, 0x01}
	syntheticProc(t, pid, []testSection{
		{name: ".text", typ: shtProgbits, flags: shfAlloc | shfExec, addr: testTextVA, data: make([]byte, 0x100), load: true},
		{name: ".note.gnu.build-id", typ: shtNote, data: buildIDNote(id)},
		{name: ".debug_info", typ: shtProgbits, data: []byte{1, 2, 3}},
	})
	var b dwarfBuilder
	quicServerDWARF(&b, false)
	root := filepath.Join(config.ProcBasePath, fmt.Sprint(pid), "root")
	writeTestELF(t, filepath.Join(root, "usr/lib/debug/.build-id/42/990001.debug"), []testSection{
		{name: ".note.gnu.build-id", typ: shtNote, data: buildIDNote(id)},
		{name: ".debug_abbrev", typ: shtProgbits, data: dwarfAbbreviations()},
		{name: ".debug_info", typ: shtProgbits, data: b.info()},
	})
	exe := filepath.Join(config.ProcBasePath, fmt.Sprint(pid), "exe")
	_, _, own, ok := openLayoutDWARF(exe, pid)
	if !own || ok {
		t.Fatalf("openLayoutDWARF = own %v ok %v, want the binary's own unreadable DWARF and no debug file", own, ok)
	}
	if _, resolved := resolveH3PeerPaths(exe, pid, ""); resolved {
		t.Fatal("a peer walk came from a debug file for a binary carrying its own DWARF")
	}
}

func TestAProcessLayoutNeedsAProcessAndAFile(t *testing.T) {
	goLayoutProc(t, 1)
	exe, err := openExecutable(filepath.Join(config.ProcBasePath, "1", "exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exe.Close() }()
	if newProcessLayout(nil, 1) != nil || newProcessLayout(exe, 0) != nil {
		t.Error("a process layout without a file or a process")
	}
	a, b := newProcessLayout(exe, 9), newProcessLayout(exe, 9)
	if a == nil || b == nil || a.pid != 9 || a.cookie == b.cookie || a.cookie == layoutCookie(exe) {
		t.Fatalf("process layouts %+v %+v, want a cookie of each one's own", a, b)
	}
	if l := layoutForSource(exe, true, 9); l != nil {
		t.Errorf("an own-DWARF layout with nothing to publish = %+v", l)
	}
}

func TestProcessLayoutProbesSkipABinaryThatIsNotGo(t *testing.T) {
	goLayoutProcOf(t, rustLikeSections("main.main"), 4300)
	f := installFakeAttacher(t, nil)
	withLayoutMaps(t, "h3_offsets")
	stubH3Returns(t)
	if links := AttachGoProcessLayoutProbes(h3Programs(), 4300); len(links) != 0 || len(f.calls) != 0 {
		t.Fatalf("%d links, %d attaches for a binary without a Go function table", len(links), len(f.calls))
	}
	if mayHaveProcessLayouts(filepath.Join(config.ProcBasePath, "missing", "exe")) {
		t.Error("a missing executable may have process layouts")
	}
	if AttachGoProcessLayoutProbes(h3Programs(), 0) != nil {
		t.Error("a host-wide target got process layouts")
	}
}

func TestHTTP3ProcessSitesAreNotAttachedForABinaryWithItsOwnDWARF(t *testing.T) {
	goLayoutProc(t, 4296)
	f := installFakeAttacher(t, nil)
	withLayoutMaps(t, "h3_offsets")
	stubH3Returns(t)
	if links := attachGoHTTP3(h3Programs(), 4296, true); len(links) != 0 || len(f.calls) != 0 {
		t.Fatalf("%d links, %d attaches for a binary whose layout sites are shared", len(links), len(f.calls))
	}
}
