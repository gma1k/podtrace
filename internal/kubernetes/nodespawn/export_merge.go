package nodespawn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

// exportMerger combines the --export output of a trace that spans several
// nodes into one document a parser can read. Tagging each line with its node,
// as the text report does, would leave neither valid JSON nor valid CSV.
type exportMerger struct {
	out io.Writer

	mu          sync.Mutex
	reports     map[string]json.RawMessage
	wroteHeader bool
}

// nodeExport receives one node's export. finish is called once its stream has
// ended and reports whether the node delivered an export at all.
type nodeExport interface {
	io.Writer
	finish() error
}

func newExportMerger(out io.Writer) *exportMerger {
	return &exportMerger{out: out, reports: map[string]json.RawMessage{}}
}

func (m *exportMerger) forNode(format, node string) nodeExport {
	if strings.EqualFold(strings.TrimSpace(format), "csv") {
		return &csvNodeExport{merger: m, node: node}
	}
	return &jsonNodeExport{merger: m, node: node}
}

// close writes the collected JSON reports as one object keyed by node.
func (m *exportMerger) close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reports) == 0 {
		return nil
	}
	enc := json.NewEncoder(m.out)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"nodes": m.reports})
}

type jsonNodeExport struct {
	merger *exportMerger
	node   string
	buf    bytes.Buffer
}

func (w *jsonNodeExport) Write(p []byte) (int, error) { return w.buf.Write(p) }

// finish keeps the object that holds the report. A stream read from the pod's
// log, which is what remains without pods/attach, carries the log lines too,
// and those are JSON objects themselves.
func (w *jsonNodeExport) finish() error {
	dec := json.NewDecoder(&w.buf)
	for {
		var doc json.RawMessage
		if err := dec.Decode(&doc); err != nil {
			return fmt.Errorf("node %s delivered no JSON report: %w", w.node, err)
		}
		var report struct {
			Summary json.RawMessage `json:"summary"`
		}
		if json.Unmarshal(doc, &report) == nil && len(report.Summary) > 0 {
			w.merger.mu.Lock()
			defer w.merger.mu.Unlock()
			w.merger.reports[w.node] = doc
			return nil
		}
	}
}

// csvNodeExport adds a leading node column to each record and writes the
// header once for all nodes.
type csvNodeExport struct {
	merger     *exportMerger
	node       string
	buf        []byte
	scanned    int
	quoted     bool
	sawHeader  bool
	writeError error
}

func (w *csvNodeExport) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	start := 0
	for ; w.scanned < len(w.buf); w.scanned++ {
		switch w.buf[w.scanned] {
		case '"':
			w.quoted = !w.quoted
		case '\n':
			if w.quoted {
				continue
			}
			w.record(w.buf[start : w.scanned+1])
			start = w.scanned + 1
		}
	}
	w.buf = append(w.buf[:0], w.buf[start:]...)
	w.scanned -= start
	return len(p), w.writeError
}

func (w *csvNodeExport) record(line []byte) {
	w.merger.mu.Lock()
	defer w.merger.mu.Unlock()
	first := w.node
	if !w.sawHeader {
		w.sawHeader = true
		if w.merger.wroteHeader {
			return
		}
		w.merger.wroteHeader = true
		first = "node"
	}
	if _, err := w.merger.out.Write(append([]byte(first+","), line...)); err != nil && w.writeError == nil {
		w.writeError = err
	}
}

func (w *csvNodeExport) finish() error {
	if !w.sawHeader {
		return fmt.Errorf("node %s delivered no CSV report", w.node)
	}
	return w.writeError
}
