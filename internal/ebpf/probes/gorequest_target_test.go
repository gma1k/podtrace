//go:build linux

package probes

import (
	"os"
	"path/filepath"
	"testing"
)

func targetParts(code uint64) (mode, arg, a, b uint64) {
	return code >> 40, (code >> 32) & 0xff, code & 0xffff, (code >> 16) & 0xffff
}

func TestTheGRPCStreamMethodFollowsTheGRPCGoVersion(t *testing.T) {
	for _, c := range []struct {
		minor      int
		mode, a, b uint64
	}{
		{86, goTargetDirect, 16, 0},
		{77, goTargetDirect, 16, 0},
		{76, goTargetIndirect, 0, 24},
		{69, goTargetIndirect, 0, 24},
		{68, goTargetDirect, 88, 0},
		{66, goTargetDirect, 88, 0},
		{65, goTargetDirect, 80, 0},
		{37, goTargetDirect, 80, 0},
		{36, goTargetDirect, 72, 0},
		{30, goTargetDirect, 72, 0},
	} {
		mode, arg, a, b := targetParts(grpcMethodTarget(c.minor))
		if mode != c.mode || arg != 3 || a != c.a || b != c.b {
			t.Errorf("v1.%d: mode=%d arg=%d a=%d b=%d, want mode=%d arg=3 a=%d b=%d", c.minor, mode, arg, a, b, c.mode, c.a, c.b)
		}
	}
}

func TestModuleMinorVersions(t *testing.T) {
	for _, c := range []struct {
		version string
		minor   int
		ok      bool
	}{
		{"v1.86.0", 86, true},
		{"v1.77.0-dev", 77, true},
		{"v1.60.0+incompatible", 60, true},
		{"v2.1.0", 0, false},
		{"(devel)", 0, false},
		{"v1.x.0", 0, false},
		{"v1", 0, false},
		{"v1.-3.0", 0, false},
	} {
		if minor, ok := moduleMinorVersion(c.version, 1); minor != c.minor || ok != c.ok {
			t.Errorf("%q: (%d, %v), want (%d, %v)", c.version, minor, ok, c.minor, c.ok)
		}
	}
}

func TestTheStdlibHandlersReadTheirRequestArgument(t *testing.T) {
	want := map[string][4]uint64{
		"net/http.serverHandler.ServeHTTP":                 {goTargetHTTPRequest, 3, httpRequestMethod, httpRequestURL},
		"golang.org/x/net/http2.(*serverConn).runHandler":  {goTargetHTTPRequest, 2, httpRequestMethod, httpRequestURL},
		"net/http/internal/http2.(*serverConn).runHandler": {goTargetHTTPRequest, 2, http2ServerRequestMethod, http2ServerRequestURL},
		"net/http.(*http2serverConn).runHandler":           {goTargetHTTPRequest, 2, httpRequestMethod, httpRequestURL},
		"google.golang.org/grpc.(*Server).handleStream":    {},
	}
	for _, h := range goRequestHandlers {
		w, listed := want[h.symbol]
		if !listed {
			t.Errorf("%s has no expected target", h.symbol)
			continue
		}
		if w[0] == 0 {
			continue
		}
		mode, arg, a, b := targetParts(h.target(""))
		if mode != w[0] || arg != w[1] || a != w[2] || b != w[3] {
			t.Errorf("%s: mode=%d arg=%d a=%d b=%d, want %v", h.symbol, mode, arg, a, b, w)
		}
	}
}

func TestAGRPCBinaryNamesItsStreamsByItsGRPCGoVersion(t *testing.T) {
	bin := grpcFixtureWithoutDWARF(t)
	mode, arg, a, b := targetParts(grpcStreamTarget(bin))
	if mode != goTargetDirect || arg != 3 || a != 16 || b != 0 {
		t.Fatalf("target mode=%d arg=%d a=%d b=%d, want the v1.77+ layout of the fixture's grpc-go", mode, arg, a, b)
	}
}

func TestAnExecutableWithoutGRPCGoLeavesItsStreamsUnnamed(t *testing.T) {
	notELF := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(notELF, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := grpcStreamTarget(notELF); code != 0 {
		t.Errorf("target %#x for a file that is not an executable", code)
	}
	exe := filepath.Join(t.TempDir(), "exe")
	writeTestELF(t, exe, []testSection{{name: ".text", typ: shtProgbits, data: []byte{0xc3}}})
	if code := grpcStreamTarget(exe); code != 0 {
		t.Errorf("target %#x for an executable that does not link grpc-go", code)
	}
}

func TestGoRequestProbesCarryTheirHandlersTarget(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4320)
	withContinuousProfiling(t, true)
	f := installFakeAttacher(t, nil)
	coll := placeholderPrograms(
		"uprobe_go_nethttp_serve", "uprobe_go_nethttp_serve_ret",
		"uprobe_go_h2_handler", "uprobe_go_h2_handler_ret",
		"uprobe_go_grpc_handle_stream", "uprobe_go_grpc_handle_stream_ret")
	links := AttachGoRequestProbes(coll, 4320)
	if len(links) == 0 {
		t.Fatal("no request probes attached to a gRPC server binary")
	}
	grpcEntry := coll.Programs["uprobe_go_grpc_handle_stream"]
	var sawGRPC bool
	for _, c := range f.calls {
		if c.prog == grpcEntry {
			sawGRPC = true
		}
		if c.cookie != grpcMethodTarget(86) || c.pid != 0 {
			t.Errorf("site %+v, want the v1.77+ stream target on a site shared by the file", c)
		}
	}
	if !sawGRPC {
		t.Fatalf("calls %+v, want the handleStream entry", f.calls)
	}
	for _, l := range links {
		_ = l.Close()
	}
}

func TestAHandlerWithoutATargetAttachesUnnamed(t *testing.T) {
	processesRunning(t, grpcFixtureWithoutDWARF(t), 4321)
	withContinuousProfiling(t, true)
	f := installFakeAttacher(t, nil)
	orig := goRequestHandlers
	goRequestHandlers = []goRequestHandler{{symbol: "google.golang.org/grpc.(*Server).handleStream",
		entryProg: "uprobe_go_grpc_handle_stream", retProg: "uprobe_go_grpc_handle_stream_ret"}}
	t.Cleanup(func() { goRequestHandlers = orig })
	coll := placeholderPrograms("uprobe_go_grpc_handle_stream", "uprobe_go_grpc_handle_stream_ret")
	links := AttachGoRequestProbes(coll, 4321)
	if len(links) == 0 {
		t.Fatal("a handler without a target was not attached")
	}
	for _, c := range f.calls {
		if c.cookie != 0 {
			t.Errorf("site %+v carries a target although its handler has none", c)
		}
	}
	for _, l := range links {
		_ = l.Close()
	}
}
