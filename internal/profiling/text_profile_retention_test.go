package profiling

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func textProfileServer(t *testing.T, body string) *PodProfiler {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	host, port := mustParseAddr(t, srv.Listener.Addr().String())
	p := NewPodProfiler(host, []int{port})
	p.foundPort.Store(int64(port))
	return p
}

func largeHeapText() string {
	var b strings.Builder
	b.WriteString("heap profile: 1: 1024 [1: 1024] @ heap/1048576\n")
	for i := 0; b.Len() < maxTextProfileBytes-256; i++ {
		b.WriteString("1: 1024 [1: 1024] @\n#\t0x0\texample.com/pkg.Alloc" + strconv.Itoa(i%8) + "+0x0\t" + strings.Repeat("f", 900) + ".go:1\n\n")
	}
	return b.String()
}

func largeGoroutineText() string {
	var b strings.Builder
	for i := 0; b.Len() < maxTextProfileBytes-256; i++ {
		b.WriteString("goroutine " + strconv.Itoa(i) + " [chan receive]:\nruntime.gopark()\n\t" + strings.Repeat("p", 900) + ".go:100\n\n")
	}
	return b.String()
}

func TestStoredTextProfileResultsDoNotPinTheirBody(t *testing.T) {
	for name, fetch := range map[string]struct {
		body  string
		fetch func(*PodProfiler) *ProfileResult
	}{
		"heap":      {largeHeapText(), func(p *PodProfiler) *ProfileResult { return p.FetchHeap(context.Background()) }},
		"goroutine": {largeGoroutineText(), func(p *PodProfiler) *ProfileResult { return p.FetchGoroutine(context.Background()) }},
	} {
		p := textProfileServer(t, fetch.body)
		before := liveHeapBytes()
		result := fetch.fetch(p)
		after := liveHeapBytes()
		runtime.KeepAlive(result)
		if !result.Available {
			t.Fatalf("%s: fetch failed: %s", name, result.Error)
		}
		if held := int64(after) - int64(before); held > maxTextProfileBytes/4 {
			t.Errorf("%s: a stored result holds %d bytes, want the body released", name, held)
		}
	}
}

func TestTextProfileFindingsSurviveDroppingTheBody(t *testing.T) {
	heap := textProfileServer(t, largeHeapText()).FetchHeap(context.Background())
	if len(heap.TopFunctions) != 8 || !strings.HasPrefix(heap.TopFunctions[0].Function, "example.com/pkg.Alloc") {
		t.Fatalf("heap TopFunctions = %+v, want the 8 allocating functions", heap.TopFunctions)
	}
	goroutines := textProfileServer(t, largeGoroutineText()).FetchGoroutine(context.Background())
	if goroutines.GoroutineCount == 0 || goroutines.BlockedCount != goroutines.GoroutineCount {
		t.Fatalf("goroutines = %d blocked of %d, want every goroutine counted as blocked", goroutines.BlockedCount, goroutines.GoroutineCount)
	}
}

func TestFetchTextCutsTheBodyAtTheCap(t *testing.T) {
	p := textProfileServer(t, strings.Repeat("x", maxTextProfileBytes+1024))
	body, err := p.fetchText(context.Background(), p.endpoint(p.foundPort.Load(), "/debug/pprof/heap?debug=1"))
	if err != nil {
		t.Fatalf("fetchText: %v", err)
	}
	if len(body) != maxTextProfileBytes {
		t.Fatalf("body is %d bytes, want the %d cap", len(body), maxTextProfileBytes)
	}
}

func TestFetchTextReportsABodyCutShort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1024")
		_, _ = w.Write([]byte("short"))
	}))
	t.Cleanup(srv.Close)
	host, port := mustParseAddr(t, srv.Listener.Addr().String())
	p := NewPodProfiler(host, []int{port})
	if _, err := p.fetchText(context.Background(), p.endpoint(int64(port), "/")); err == nil {
		t.Fatal("fetchText accepted a body shorter than its Content-Length")
	}
}
