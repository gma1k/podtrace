package metricsexporter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime/pprof"
	"runtime/trace"
	"strings"
	"testing"
	"time"

	"github.com/google/pprof/profile"
)

func servePprof(handler http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	handler(rr, r)
	return rr
}

func cancelledRequest(method, target string, body io.Reader) *http.Request {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return httptest.NewRequest(method, target, body).WithContext(ctx)
}

func namedProfile(name string) *pprof.Profile {
	if p := pprof.Lookup(name); p != nil {
		return p
	}
	return pprof.NewProfile(name)
}

func withWriteProfile(t *testing.T, write func(p *pprof.Profile, w io.Writer) error) {
	t.Helper()
	original := writeProfile
	writeProfile = write
	t.Cleanup(func() { writeProfile = original })
}

func TestPprofIndexListsRuntimeAndBuiltInProfiles(t *testing.T) {
	namedProfile("podtrace-index<b>")
	for _, target := range []string{"/debug/pprof/", "/elsewhere"} {
		rr := servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, target, nil))
		body := rr.Body.String()
		if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("%s: status %d, content type %q", target, rr.Code, rr.Header().Get("Content-Type"))
		}
		for _, want := range []string{"heap?debug=1", "cmdline?debug=1", "goroutine?debug=2", "podtrace-index&lt;b&gt;", "CPU profile."} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: index lacks %q", target, want)
			}
		}
		if strings.Contains(body, "podtrace-index<b>") {
			t.Errorf("%s: index writes a profile name unescaped", target)
		}
	}
}

func TestPprofNamedProfileAnswersBinaryOrText(t *testing.T) {
	rr := servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?gc=1", nil))
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Disposition") != `attachment; filename="heap"` {
		t.Fatalf("heap: status %d, disposition %q", rr.Code, rr.Header().Get("Content-Disposition"))
	}
	if _, err := profile.Parse(rr.Body); err != nil {
		t.Fatalf("heap is not a pprof profile: %v", err)
	}

	rr = servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/goroutine?debug=1", nil))
	if rr.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(rr.Body.String(), "goroutine profile:") {
		t.Fatalf("goroutine debug=1: content type %q, body %.80q", rr.Header().Get("Content-Type"), rr.Body.String())
	}

	rr = servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/no-such-profile", nil))
	if rr.Code != http.StatusNotFound || rr.Header().Get("X-Go-Pprof") != "1" {
		t.Fatalf("unknown profile: status %d", rr.Code)
	}
}

func TestPprofDeltaProfileReturnsTheDifference(t *testing.T) {
	rr := servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?seconds=1", nil))
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Disposition") != `attachment; filename="heap-delta"` {
		t.Fatalf("delta: status %d, body %.80q", rr.Code, rr.Body.String())
	}
	delta, err := profile.Parse(rr.Body)
	if err != nil {
		t.Fatalf("delta is not a pprof profile: %v", err)
	}
	if delta.DurationNanos < int64(time.Second) {
		t.Fatalf("delta duration = %d, want at least a second", delta.DurationNanos)
	}
}

func TestPprofDeltaProfileRejectsBadRequests(t *testing.T) {
	namedProfile("podtrace-delta-unsupported")
	for target, want := range map[string]string{
		"/debug/pprof/heap?seconds=abc":                     "must be a positive integer",
		"/debug/pprof/heap?seconds=0":                       "must be a positive integer",
		"/debug/pprof/podtrace-delta-unsupported?seconds=1": "not supported for this profile type",
		"/debug/pprof/heap?seconds=1&debug=1":               "seconds and debug params are incompatible",
	} {
		rr := servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, target, nil))
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), want) {
			t.Errorf("%s: status %d, body %q", target, rr.Code, rr.Body.String())
		}
	}
}

func TestPprofDeltaProfileStopsWithTheRequest(t *testing.T) {
	rr := servePprof(pprofIndex, cancelledRequest(http.MethodGet, "/debug/pprof/heap?seconds=5", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), context.Canceled.Error()) {
		t.Fatalf("cancelled: status %d, body %q", rr.Code, rr.Body.String())
	}

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?seconds=5", nil).WithContext(ctx)
	rr = servePprof(pprofIndex, request)
	if rr.Code != http.StatusRequestTimeout {
		t.Fatalf("deadline: status %d, body %q", rr.Code, rr.Body.String())
	}
}

func TestPprofDeltaProfileReportsSamplingFailures(t *testing.T) {
	withWriteProfile(t, func(*pprof.Profile, io.Writer) error { return errors.New("write failed") })
	rr := servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?seconds=1", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "failed to collect profile") {
		t.Fatalf("first sample: status %d, body %q", rr.Code, rr.Body.String())
	}

	calls := 0
	withWriteProfile(t, func(p *pprof.Profile, w io.Writer) error {
		calls++
		if calls == 1 {
			return p.WriteTo(w, 0)
		}
		_, err := io.WriteString(w, "not a profile")
		return err
	})
	rr = servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?seconds=1", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "failed to collect profile") {
		t.Fatalf("second sample: status %d, body %q", rr.Code, rr.Body.String())
	}

	calls = 0
	withWriteProfile(t, func(p *pprof.Profile, w io.Writer) error {
		calls++
		if calls == 1 {
			return p.WriteTo(w, 0)
		}
		return pprof.Lookup("goroutine").WriteTo(w, 0)
	})
	rr = servePprof(pprofIndex, httptest.NewRequest(http.MethodGet, "/debug/pprof/heap?seconds=1", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "failed to compute delta") {
		t.Fatalf("incompatible samples: status %d, body %q", rr.Code, rr.Body.String())
	}
}

func TestPprofCmdlineJoinsEscapedArgumentsWithNUL(t *testing.T) {
	original := os.Args
	os.Args = []string{"/podtrace", "agent", "--label=<a&b>"}
	t.Cleanup(func() { os.Args = original })
	rr := servePprof(pprofCmdline, httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil))
	if want := "/podtrace\x00agent\x00--label=&lt;a&amp;b&gt;"; rr.Code != http.StatusOK || rr.Body.String() != want {
		t.Fatalf("cmdline: status %d, body %q, want %q", rr.Code, rr.Body.String(), want)
	}
}

func TestPprofCPUProfileSamplesForTheRequestedTime(t *testing.T) {
	server := &http.Server{WriteTimeout: time.Second, ReadHeaderTimeout: time.Second}
	request := httptest.NewRequest(http.MethodGet, "/debug/pprof/profile?seconds=1", nil)
	request = request.WithContext(context.WithValue(request.Context(), http.ServerContextKey, server))
	rr := servePprof(pprofCPUProfile, request)
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Disposition") != `attachment; filename="profile"` {
		t.Fatalf("profile: status %d", rr.Code)
	}
	if _, err := profile.Parse(rr.Body); err != nil {
		t.Fatalf("profile is not a pprof profile: %v", err)
	}

	rr = servePprof(pprofCPUProfile, cancelledRequest(http.MethodGet, "/debug/pprof/profile?seconds=abc", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("default duration: status %d", rr.Code)
	}
}

func TestPprofCPUProfileReportsAProfileAlreadyRunning(t *testing.T) {
	if err := pprof.StartCPUProfile(io.Discard); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer pprof.StopCPUProfile()
	rr := servePprof(pprofCPUProfile, cancelledRequest(http.MethodGet, "/debug/pprof/profile", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "Could not enable CPU profiling") {
		t.Fatalf("busy profiler: status %d, body %q", rr.Code, rr.Body.String())
	}
}

func TestPprofTraceRecordsForTheRequestedTime(t *testing.T) {
	rr := servePprof(pprofTrace, httptest.NewRequest(http.MethodGet, "/debug/pprof/trace?seconds=0.05", nil))
	if rr.Code != http.StatusOK || rr.Body.Len() == 0 || rr.Header().Get("Content-Disposition") != `attachment; filename="trace"` {
		t.Fatalf("trace: status %d, %d bytes", rr.Code, rr.Body.Len())
	}

	rr = servePprof(pprofTrace, cancelledRequest(http.MethodGet, "/debug/pprof/trace?seconds=abc", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("default duration: status %d", rr.Code)
	}
}

func TestPprofTraceReportsATraceAlreadyRunning(t *testing.T) {
	if err := trace.Start(io.Discard); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer trace.Stop()
	rr := servePprof(pprofTrace, cancelledRequest(http.MethodGet, "/debug/pprof/trace", nil))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "Could not enable tracing") {
		t.Fatalf("busy tracer: status %d, body %q", rr.Code, rr.Body.String())
	}
}

func TestPprofSymbolResolvesProgramCounters(t *testing.T) {
	pc := reflect.ValueOf(pprofSymbol).Pointer()
	query := fmt.Sprintf("%#x+0x1", pc)
	for name, request := range map[string]*http.Request{
		"get":  httptest.NewRequest(http.MethodGet, "/debug/pprof/symbol?"+query, nil),
		"post": httptest.NewRequest(http.MethodPost, "/debug/pprof/symbol", strings.NewReader(query)),
	} {
		body := servePprof(pprofSymbol, request).Body.String()
		if !strings.HasPrefix(body, "num_symbols: 1\n") || !strings.Contains(body, "pprofSymbol") {
			t.Errorf("%s: body %q", name, body)
		}
		if strings.Count(body, "\n") != 2 {
			t.Errorf("%s: an unknown counter resolved: %q", name, body)
		}
	}
}

func TestPprofSymbolSkipsCountersWiderThanAnAddress(t *testing.T) {
	pc := reflect.ValueOf(pprofSymbol).Pointer()
	query := fmt.Sprintf("0x1%016x+%#x", pc, pc)
	body := servePprof(pprofSymbol, httptest.NewRequest(http.MethodGet, "/debug/pprof/symbol?"+query, nil)).Body.String()
	if want := fmt.Sprintf("num_symbols: 1\n%#x ", pc); !strings.HasPrefix(body, want) || strings.Count(body, "\n") != 2 {
		t.Fatalf("body %q, want only the in-range counter resolved", body)
	}
}

func TestPprofSymbolBoundsTheRequestBody(t *testing.T) {
	body := bytes.Repeat([]byte("0x1+"), maxSymbolRequestBytes/4+1)
	rr := servePprof(pprofSymbol, httptest.NewRequest(http.MethodPost, "/debug/pprof/symbol", bytes.NewReader(body)))
	if !strings.Contains(rr.Body.String(), "reading request: http: request body too large") {
		t.Fatalf("oversized body: %q", rr.Body.String())
	}
}
