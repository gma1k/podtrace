// Minimal OTLP/HTTP sink for e2e inspection. It accepts POST /v1/traces and
// POST /v1/metrics, logs the printable strings found in each protobuf body
// (span names, metric names and string attribute values are UTF-8 in the wire
// format), and serves a running tally per signal at /stats/traces and
// /stats/metrics.
//
// Assertions should read the tally, not the log. A PodTrace with a broad filter
// produces tens of thousands of span lines, which rotates the far rarer metric
// lines out of the window `kubectl logs` can read — a test that greps the log
// then fails for a reason that has nothing to do with the code under test.
package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

// printableRuns emits maximal runs of printable ASCII (>= minLen) from b, one
// per line, mimicking strings(1). This surfaces span names, metric names and
// attribute values from the OTLP protobuf without decoding it.
func printableRuns(b []byte, minLen int) []string {
	var out []string
	start := -1
	for i := 0; i <= len(b); i++ {
		printable := i < len(b) && b[i] >= 0x20 && b[i] < 0x7f
		if printable {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= minLen {
				out = append(out, string(b[start:i]))
			}
			start = -1
		}
	}
	return out
}

// readBody decompresses the request when the client compressed it. The OTLP
// HTTP exporters gzip by default, and a gzip stream has no printable runs at
// all, so skipping this step would make every body look empty.
//
// Both the compressed and the decompressed body are capped at maxBodyBytes, so
// a stuck or misbehaving exporter cannot exhaust the sink's memory.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if r.Header.Get("Content-Encoding") != "gzip" {
		return io.ReadAll(body)
	}
	reader, err := gzip.NewReader(body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	decoded, err := io.ReadAll(io.LimitReader(reader, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(decoded) > maxBodyBytes {
		return nil, fmt.Errorf("decompressed body exceeds %d bytes", maxBodyBytes)
	}
	return decoded, nil
}

const maxBodyBytes = 32 << 20

// maxRuns caps the distinct strings kept per signal. A string over the cap is
// counted in Dropped, so an assertion that something is absent can tell "never
// sent" from "not kept".
const maxRuns = 20000

type signalTally struct {
	Requests int
	Errors   int
	Dropped  int
	Runs     map[string]bool
}

// tally keeps the signals apart: spans and metrics carry many of the same
// attribute names, so a shared set would let one signal satisfy an assertion
// about the other.
type tally struct {
	mu      sync.Mutex
	signals map[string]*signalTally
}

func newTally() *tally {
	return &tally{signals: map[string]*signalTally{
		"traces":  {Runs: map[string]bool{}},
		"metrics": {Runs: map[string]bool{}},
	}}
}

func (t *tally) record(signal string, runs []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.signals[signal]
	s.Requests++
	for _, run := range runs {
		if s.Runs[run] {
			continue
		}
		if len(s.Runs) >= maxRuns {
			s.Dropped++
			continue
		}
		s.Runs[run] = true
	}
}

func (t *tally) failed(signal string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.signals[signal].Errors++
}

func (t *tally) snapshot(signal string) map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.signals[signal]
	runs := make([]string, 0, len(s.Runs))
	for r := range s.Runs {
		runs = append(runs, r)
	}
	sort.Strings(runs)
	return map[string]any{"requests": s.Requests, "errors": s.Errors, "dropped": s.Dropped, "runs": runs}
}

func serveStats(t *tally, signal string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(t.snapshot(signal)); err != nil {
			fmt.Fprintln(os.Stderr, "stats encode error:", err)
		}
	}
}

func newMux(t *tally) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/traces", logSignal(t, "traces", "OTLP:"))
	mux.HandleFunc("/v1/metrics", logSignal(t, "metrics", "OTLPMETRIC:"))
	mux.HandleFunc("/stats/traces", serveStats(t, "traces"))
	mux.HandleFunc("/stats/metrics", serveStats(t, "metrics"))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func logSignal(t *tally, signal, prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := readBody(w, r)
		if err != nil {
			t.failed(signal)
			fmt.Fprintln(os.Stderr, prefix, "read error:", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		runs := printableRuns(body, 4)
		t.record(signal, runs)
		for _, s := range runs {
			fmt.Println(prefix, s)
		}
		w.WriteHeader(http.StatusOK)
	}
}

func main() {
	addr := ":4318"
	fmt.Fprintln(os.Stderr, "otlp-sink listening on", addr)
	server := &http.Server{
		Addr:              addr,
		Handler:           newMux(newTally()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}
