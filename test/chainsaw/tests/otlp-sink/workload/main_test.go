package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type stats struct {
	Requests int
	Errors   int
	Dropped  int
	Runs     []string
}

func post(t *testing.T, mux http.Handler, signal, body, encoding string) int {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/"+signal, strings.NewReader(body))
	r.Header.Set("Content-Encoding", encoding)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w.Code
}

func statsOf(t *testing.T, mux http.Handler, signal string) stats {
	t.Helper()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/stats/"+signal, nil))
	var got stats
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSpanStringsDoNotCountAsMetricStrings(t *testing.T) {
	mux := newMux(newTally())
	post(t, mux, "traces", "k8s.node.name\x00service.name", "")
	post(t, mux, "metrics", "podtrace_workload_l7_requests_total", "")

	metrics, traces := statsOf(t, mux, "metrics"), statsOf(t, mux, "traces")
	if slices.Contains(metrics.Runs, "k8s.node.name") || !slices.Contains(traces.Runs, "k8s.node.name") {
		t.Errorf("metrics = %+v, traces = %+v", metrics, traces)
	}
	if metrics.Requests != 1 || traces.Requests != 1 {
		t.Errorf("requests: metrics %d, traces %d, want 1 each", metrics.Requests, traces.Requests)
	}
}

func TestStringsOverTheCapAreCounted(t *testing.T) {
	tally := newTally()
	runs := make([]string, 0, maxRuns+2)
	for i := range maxRuns + 2 {
		runs = append(runs, fmt.Sprintf("run-%d", i))
	}
	tally.record("metrics", runs)
	tally.record("metrics", runs[:1])
	got := statsOf(t, newMux(tally), "metrics")
	if got.Dropped != 2 || len(got.Runs) != maxRuns {
		t.Errorf("dropped = %d, kept = %d, want 2 and %d", got.Dropped, len(got.Runs), maxRuns)
	}
}

func TestAnUndecodableBodyIsAnErrorOfItsSignal(t *testing.T) {
	mux := newMux(newTally())
	if code := post(t, mux, "metrics", "not gzip", "gzip"); code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
	if m, tr := statsOf(t, mux, "metrics").Errors, statsOf(t, mux, "traces").Errors; m != 1 || tr != 0 {
		t.Errorf("errors: metrics %d, traces %d, want 1 and 0", m, tr)
	}
}

func TestAGzippedBodyIsReadLikeAPlainOne(t *testing.T) {
	var body bytes.Buffer
	w := gzip.NewWriter(&body)
	if _, err := w.Write([]byte("podtrace_workload_l7_requests_total")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	mux := newMux(newTally())
	if code := post(t, mux, "metrics", body.String(), "gzip"); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := statsOf(t, mux, "metrics"); !slices.Contains(got.Runs, "podtrace_workload_l7_requests_total") {
		t.Errorf("stats = %+v", got)
	}
}

type brokenWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (b *brokenWriter) Write([]byte) (int, error) {
	b.writes++
	return 0, errors.New("client went away")
}

func TestAReaderThatDisconnectsLeavesTheSinkServing(t *testing.T) {
	mux := newMux(newTally())
	w := &brokenWriter{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/stats/metrics", nil))
	if w.writes == 0 {
		t.Fatal("the stats were never written")
	}
	post(t, mux, "metrics", "service.name", "")
	if got := statsOf(t, mux, "metrics").Requests; got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
}
