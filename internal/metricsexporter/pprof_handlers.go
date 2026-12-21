package metricsexporter

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/pprof/profile"
)

// The /debug/pprof endpoints are served by these handlers instead of the
// net/http/pprof package, whose import registers the same endpoints on
// http.DefaultServeMux. They answer like the standard library: binary
// profiles by default, text with debug=N, a delta with seconds=N, and the
// cmdline, symbol and trace endpoints.

const pprofPrefix = "/debug/pprof/"

// maxSymbolRequestBytes bounds the program-counter list a symbol request may
// send; go tool pprof sends a few kilobytes.
const maxSymbolRequestBytes = 1 << 20

var pprofDescriptions = map[string]string{
	"allocs":        "A sampling of all past memory allocations",
	"block":         "Stack traces that led to blocking on synchronization primitives",
	"cmdline":       "The command line invocation of the current program",
	"goroutine":     "Stack traces of all current goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
	"goroutineleak": "Stack traces of all leaked goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
	"heap":          "A sampling of memory allocations of live objects. You can specify the gc GET parameter to run GC before taking the heap sample.",
	"mutex":         "Stack traces of holders of contended mutexes",
	"profile":       "CPU profile. You can specify the duration in the seconds GET parameter. After you get the profile file, use the go tool pprof command to investigate the profile.",
	"symbol":        "Maps given program counters to function names. Counters can be specified in a GET raw query or POST body, multiple counters are separated by '+'.",
	"threadcreate":  "Stack traces that led to the creation of new OS threads",
	"trace":         "A trace of execution of the current program. You can specify the duration in the seconds GET parameter. After you get the trace file, use the go tool trace command to investigate the trace.",
}

// deltaProfiles are the profiles that accept seconds=N and answer with the
// difference between two samples taken N seconds apart.
var deltaProfiles = map[string]bool{
	"allocs":       true,
	"block":        true,
	"goroutine":    true,
	"heap":         true,
	"mutex":        true,
	"threadcreate": true,
}

func servePprofError(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Go-Pprof", "1")
	w.Header().Del("Content-Disposition")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, text)
}

// extendWriteDeadline gives a request that samples for seconds the server's
// write timeout on top of the sampling time.
func extendWriteDeadline(w http.ResponseWriter, r *http.Request, seconds float64) {
	server, ok := r.Context().Value(http.ServerContextKey).(*http.Server)
	if !ok || server.WriteTimeout <= 0 {
		return
	}
	timeout := server.WriteTimeout + time.Duration(seconds*float64(time.Second))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout))
}

func sleepFor(r *http.Request, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
	}
}

// pprofCmdline answers with the command line, arguments separated by NUL
// bytes and HTML-escaped so the answer stays text in any client.
func pprofCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	args := make([]string, len(os.Args))
	for i, arg := range os.Args {
		args[i] = html.EscapeString(arg)
	}
	_, _ = io.WriteString(w, strings.Join(args, "\x00"))
}

func pprofCPUProfile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	seconds, err := strconv.ParseInt(r.FormValue("seconds"), 10, 64)
	if seconds <= 0 || err != nil {
		seconds = 30
	}
	extendWriteDeadline(w, r, float64(seconds))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="profile"`)
	if err := pprof.StartCPUProfile(w); err != nil {
		servePprofError(w, http.StatusInternalServerError, "Could not enable CPU profiling: "+err.Error())
		return
	}
	sleepFor(r, time.Duration(seconds)*time.Second)
	pprof.StopCPUProfile()
}

func pprofTrace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	seconds, err := strconv.ParseFloat(r.FormValue("seconds"), 64)
	if seconds <= 0 || err != nil {
		seconds = 1
	}
	extendWriteDeadline(w, r, seconds)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="trace"`)
	if err := trace.Start(w); err != nil {
		servePprofError(w, http.StatusInternalServerError, "Could not enable tracing: "+err.Error())
		return
	}
	sleepFor(r, time.Duration(seconds*float64(time.Second)))
	trace.Stop()
}

func pprofSymbol(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	var out bytes.Buffer
	out.WriteString("num_symbols: 1\n")

	var in *bufio.Reader
	if r.Method == http.MethodPost {
		in = bufio.NewReader(http.MaxBytesReader(w, r.Body, maxSymbolRequestBytes))
	} else {
		in = bufio.NewReader(strings.NewReader(r.URL.RawQuery))
	}
	for {
		word, err := in.ReadSlice('+')
		if err == nil {
			word = word[:len(word)-1]
		}
		if pc, parseErr := strconv.ParseUint(string(word), 0, strconv.IntSize); parseErr == nil && pc != 0 {
			if f := runtime.FuncForPC(uintptr(pc)); f != nil {
				fmt.Fprintf(&out, "%#x %s\n", pc, f.Name())
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				fmt.Fprintf(&out, "reading request: %v\n", err)
			}
			break
		}
	}
	_, _ = w.Write(out.Bytes())
}

func pprofIndex(w http.ResponseWriter, r *http.Request) {
	if name := strings.TrimPrefix(r.URL.Path, pprofPrefix); name != "" && name != r.URL.Path {
		serveNamedProfile(w, r, name)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(pprofIndexPage())
}

type pprofEntry struct {
	name  string
	count int
}

func pprofIndexPage() []byte {
	var entries []pprofEntry
	for _, p := range pprof.Profiles() {
		entries = append(entries, pprofEntry{name: p.Name(), count: p.Count()})
	}
	for _, name := range []string{"cmdline", "profile", "symbol", "trace"} {
		entries = append(entries, pprofEntry{name: name})
	}
	slices.SortFunc(entries, func(a, b pprofEntry) int { return strings.Compare(a.name, b.name) })

	var b bytes.Buffer
	b.WriteString("<html>\n<head>\n<title>/debug/pprof/</title>\n" +
		"<style>\n.profile-name{\n\tdisplay:inline-block;\n\twidth:6rem;\n}\n</style>\n</head>\n<body>\n" +
		"/debug/pprof/\n<br>\n<p>Set debug=1 as a query parameter to export in legacy text format</p>\n<br>\n" +
		"Types of profiles available:\n<table>\n<thead><td>Count</td><td>Profile</td></thead>\n")
	for _, e := range entries {
		link := &url.URL{Path: e.name, RawQuery: "debug=1"}
		fmt.Fprintf(&b, "<tr><td>%d</td><td><a href='%s'>%s</a></td></tr>\n",
			e.count, html.EscapeString(link.String()), html.EscapeString(e.name))
	}
	b.WriteString("</table>\n<a href=\"goroutine?debug=2\">full goroutine stack dump</a>\n<br>\n<p>\n" +
		"Profile Descriptions:\n<ul>\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "<li><div class=profile-name>%s: </div> %s</li>\n",
			html.EscapeString(e.name), html.EscapeString(pprofDescriptions[e.name]))
	}
	b.WriteString("</ul>\n</p>\n</body>\n</html>")
	return b.Bytes()
}

func serveNamedProfile(w http.ResponseWriter, r *http.Request, name string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p := pprof.Lookup(name)
	if p == nil {
		servePprofError(w, http.StatusNotFound, "Unknown profile")
		return
	}
	if seconds := r.FormValue("seconds"); seconds != "" {
		serveDeltaProfile(w, r, p, seconds)
		return
	}
	if gc, _ := strconv.Atoi(r.FormValue("gc")); name == "heap" && gc > 0 {
		runtime.GC()
	}
	debug, _ := strconv.Atoi(r.FormValue("debug"))
	if debug != 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, p.Name()))
	}
	_ = p.WriteTo(w, debug)
}

func serveDeltaProfile(w http.ResponseWriter, r *http.Request, p *pprof.Profile, secondsText string) {
	seconds, err := strconv.ParseInt(secondsText, 10, 64)
	if err != nil || seconds <= 0 {
		servePprofError(w, http.StatusBadRequest, `invalid value for "seconds" - must be a positive integer`)
		return
	}
	if !deltaProfiles[p.Name()] {
		servePprofError(w, http.StatusBadRequest, `"seconds" parameter is not supported for this profile type`)
		return
	}
	extendWriteDeadline(w, r, float64(seconds))
	if debug, _ := strconv.Atoi(r.FormValue("debug")); debug != 0 {
		servePprofError(w, http.StatusBadRequest, "seconds and debug params are incompatible")
		return
	}
	before, err := sampleProfile(p)
	if err != nil {
		servePprofError(w, http.StatusInternalServerError, "failed to collect profile")
		return
	}

	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-r.Context().Done():
		if errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			servePprofError(w, http.StatusRequestTimeout, "context deadline exceeded")
		} else {
			servePprofError(w, http.StatusInternalServerError, "context canceled")
		}
		return
	case <-timer.C:
	}

	after, err := sampleProfile(p)
	if err != nil {
		servePprofError(w, http.StatusInternalServerError, "failed to collect profile")
		return
	}
	end, elapsed := after.TimeNanos, after.TimeNanos-before.TimeNanos
	before.Scale(-1)
	delta, err := profile.Merge([]*profile.Profile{before, after})
	if err != nil {
		servePprofError(w, http.StatusInternalServerError, "failed to compute delta")
		return
	}
	delta.TimeNanos = end
	delta.DurationNanos = elapsed

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-delta"`, p.Name()))
	_ = delta.Write(w)
}

// writeProfile writes p in its binary form; a variable so tests can make a
// sample fail or differ.
var writeProfile = func(p *pprof.Profile, w io.Writer) error { return p.WriteTo(w, 0) }

func sampleProfile(p *pprof.Profile) (*profile.Profile, error) {
	var buf bytes.Buffer
	if err := writeProfile(p, &buf); err != nil {
		return nil, err
	}
	taken := time.Now().UnixNano()
	sample, err := profile.Parse(&buf)
	if err != nil {
		return nil, err
	}
	sample.TimeNanos = taken
	return sample, nil
}
