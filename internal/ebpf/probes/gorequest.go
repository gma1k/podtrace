package probes

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/logger"
)

// goRequestHandler is a Go function whose invocation is one served request,
// with the entry and return-site programs that bracket it for the on-CPU
// sampler's per-request attribution.
type goRequestHandler struct {
	symbol, entryProg, retProg string
	target                     func(exePath string) uint64
}

// goRequestHandlers are the handler entry points of the Go servers podtrace
// attributes CPU to. net/http covers HTTP/1. Each HTTP/2 server runs a
// request's handler in its own goroutine through runHandler, and there are
// three: x/net's, net/http's internal one (Go 1.27+, which x/net's server also
// forwards to) and the older bundled one. For HTTP/2 over TLS runHandler calls
// serverHandler, and the outer probe keeps the request. gRPC runs each RPC in
// handleStream. quic-go's HTTP/3 server is bracketed by the HTTP/3 probes
// (AttachGoHTTP3Probes).
var goRequestHandlers = []goRequestHandler{
	{"net/http.serverHandler.ServeHTTP", "uprobe_go_nethttp_serve", "uprobe_go_nethttp_serve_ret",
		fixedTarget(goRequestTarget(goTargetHTTPRequest, 3, httpRequestMethod, httpRequestURL))},
	{"golang.org/x/net/http2.(*serverConn).runHandler", "uprobe_go_h2_handler", "uprobe_go_h2_handler_ret",
		fixedTarget(goRequestTarget(goTargetHTTPRequest, 2, httpRequestMethod, httpRequestURL))},
	{"net/http/internal/http2.(*serverConn).runHandler", "uprobe_go_h2_handler", "uprobe_go_h2_handler_ret",
		fixedTarget(goRequestTarget(goTargetHTTPRequest, 2, http2ServerRequestMethod, http2ServerRequestURL))},
	{"net/http.(*http2serverConn).runHandler", "uprobe_go_h2_handler", "uprobe_go_h2_handler_ret",
		fixedTarget(goRequestTarget(goTargetHTTPRequest, 2, httpRequestMethod, httpRequestURL))},
	{"google.golang.org/grpc.(*Server).handleStream", "uprobe_go_grpc_handle_stream", "uprobe_go_grpc_handle_stream_ret",
		grpcStreamTarget},
}

// A request target code tells the handler entry probe where the request's
// method and path are: in which argument register (counted in the Go
// register ABI, the same on amd64 and arm64) and at which offsets.
const (
	goTargetHTTPRequest uint64 = 1
	goTargetDirect      uint64 = 2
	goTargetIndirect    uint64 = 3
)

// The stdlib request layouts. http.Request has kept Method and URL first
// since Go 1.0; Go 1.27's internal HTTP/2 server hands its handlers a
// ServerRequest with a context and the protocol fields first.
const (
	httpRequestMethod        = 0
	httpRequestURL           = 16
	http2ServerRequestMethod = 48
	http2ServerRequestURL    = 64
)

func goRequestTarget(mode, arg, a, b uint64) uint64 {
	return mode<<40 | arg<<32 | b<<16 | a
}

func fixedTarget(code uint64) func(string) uint64 {
	return func(string) uint64 { return code }
}

// grpcStreamTarget locates the method of the stream handleStream serves in
// the grpc-go version an executable was built with.
func grpcStreamTarget(exePath string) uint64 {
	minor, ok := grpcGoMinorVersion(exePath)
	if !ok {
		return 0
	}
	return grpcMethodTarget(minor)
}

// grpcMethodTarget is where grpc-go v1.minor keeps a stream's method, which
// moved as its stream types changed: a *Stream with the method after the
// transport fields, then a ServerStream holding a *Stream, and from v1.77 a
// ServerStream embedding Stream by value.
func grpcMethodTarget(minor int) uint64 {
	const streamArg = 3
	switch {
	case minor >= 77:
		return goRequestTarget(goTargetDirect, streamArg, 16, 0)
	case minor >= 69:
		return goRequestTarget(goTargetIndirect, streamArg, 0, 24)
	case minor >= 66:
		return goRequestTarget(goTargetDirect, streamArg, 88, 0)
	case minor >= 37:
		return goRequestTarget(goTargetDirect, streamArg, 80, 0)
	default:
		return goRequestTarget(goTargetDirect, streamArg, 72, 0)
	}
}

// grpcGoMinorVersion returns the minor version of grpc-go v1 an executable
// was built with.
func grpcGoMinorVersion(exePath string) (minor int, ok bool) {
	defer recoverParse("grpcGoMinorVersion")
	f, err := openELFCapped(exePath)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	version, ok := safeelf.GoModuleVersion(f.File, "google.golang.org/grpc")
	if !ok {
		return 0, false
	}
	return moduleMinorVersion(version, 1)
}

// moduleMinorVersion parses the minor version of a "vMAJOR.MINOR.PATCH"
// module version whose major version is major.
func moduleMinorVersion(version string, major int) (int, bool) {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 || parts[0] != strconv.Itoa(major) {
		return 0, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return 0, false
	}
	return minor, true
}

// goConnectionServers are functions that, called from inside a request
// handler, turn it into the server of a whole connection.
var goConnectionServers = []struct{ symbol, prog string }{
	{"golang.org/x/net/http2.(*Server).ServeConn", "uprobe_go_h2_serve_conn"},
	{"golang.org/x/net/http2.(*Server).serveConn", "uprobe_go_h2_serve_conn"},
	{"net/http/internal/http2.(*Server).ServeConn", "uprobe_go_h2_serve_conn"},
	{"net/http/internal/http2.(*Server).serveConn", "uprobe_go_h2_serve_conn"},
	{"net/http.(*http2Server).ServeConn", "uprobe_go_h2_serve_conn"},
	{"net/http.(*http2Server).serveConn", "uprobe_go_h2_serve_conn"},
}

// goRequestProbesWanted reports whether anything reads a Go request's id:
// the continuous profiler in the agent, or a diagnose run stamping requests.
func goRequestProbesWanted() bool {
	return config.ContinuousProfilingEnabled || config.RequestStamping
}

// AttachGoRequestProbes brackets every request handler a Go binary contains,
// so the on-CPU sampler can charge a sample, and request stamping an event,
// to the request its goroutine is serving.
func AttachGoRequestProbes(coll *ebpf.Collection, pid uint32) []link.Link {
	if pid == 0 || coll == nil || !goRequestProbesWanted() {
		return nil
	}
	exePath := filepath.Join(config.ProcBasePath, fmt.Sprintf("%d", pid), "exe")
	exe, err := openExecutable(exePath)
	if err != nil {
		logger.Debug("Go request probes: cannot open executable",
			zap.String("path", exePath), zap.Error(err))
		return nil
	}
	defer func() { _ = exe.Close() }()
	parsed := exe.Path()
	var links []link.Link
	for _, h := range goRequestHandlers {
		if _, ok := goSymbolFileOffset(parsed, h.symbol); !ok {
			continue
		}
		var layout *siteLayout
		if h.target != nil {
			if code := h.target(parsed); code != 0 {
				layout = &siteLayout{cookie: code}
			}
		}
		links = append(links, attachGoEntryReturnProbes(coll, exe, parsed, pid, h.symbol, h.entryProg, h.retProg, layout)...)
	}
	for _, c := range goConnectionServers {
		prog := coll.Programs[c.prog]
		if prog == nil {
			continue
		}
		if l, ok := attachGoUprobeBySymbol(exe, parsed, c.symbol, prog, nil); ok {
			links = append(links, l)
		}
	}
	return links
}
