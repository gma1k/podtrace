package exporter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/gma1k/podtrace/internal/netguard"
)

func TestAnExportKeepsAFewErrorsCutShortAndCountsTheRest(t *testing.T) {
	var outcome exportOutcome
	huge := strings.Repeat("b", 4<<20)
	for i := 0; i < 20; i++ {
		outcome.record(permanent(errors.New("collector said: "+huge)), "t")
	}

	err := outcome.err()
	var partial *PartialExportError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %T, want *PartialExportError", err)
	}
	text := err.Error()
	if len(text) > maxRecordedErrors*(maxRecordedErrorBytes+8)+64 {
		t.Fatalf("export error text is %d bytes, want it bounded", len(text))
	}
	if !strings.HasSuffix(text, "(12 more errors)") {
		t.Fatalf("export error text does not count the errors it left out: %q", text[len(text)-40:])
	}
	if got := strings.Count(text, "collector said"); got != maxRecordedErrors {
		t.Fatalf("export error text holds %d errors, want %d", got, maxRecordedErrors)
	}
}

func TestARecordedErrorStillUnwrapsToItsCause(t *testing.T) {
	var outcome exportOutcome
	outcome.record(netguard.ErrBlocked, "t")

	err := outcome.err()
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("errors.Is no longer reaches the recorded error: %v", err)
	}
	if strings.Contains(err.Error(), "more errors") {
		t.Fatalf("one error reported as several: %q", err.Error())
	}
}

func TestARecordedErrorIsValidUTF8AndOwnsItsText(t *testing.T) {
	cause := errors.New(strings.Repeat("é", maxRecordedErrorBytes) + "\xff")
	recorded := newRecordedError(cause)
	if !strings.HasSuffix(recorded.Error(), "...") || len(recorded.Error()) > maxRecordedErrorBytes+3 {
		t.Fatalf("recorded text = %d bytes, want it cut to %d", len(recorded.Error()), maxRecordedErrorBytes)
	}
	if strings.ContainsRune(strings.TrimSuffix(recorded.Error(), "..."), '�') {
		t.Fatal("cut text split a rune")
	}
	if pointsIntoText(recorded.Error(), cause.Error()) {
		t.Fatal("the recorded text shares memory with the collector's full error text")
	}
}

func TestTheRejectionMessageIsCutLikeAnyRecordedError(t *testing.T) {
	var outcome exportOutcome
	outcome.reject(3, errors.New(strings.Repeat("r", 1<<20)))

	var rejected *RejectedSpansError
	if err := outcome.err(); !errors.As(err, &rejected) || rejected.Spans != 3 {
		t.Fatalf("err = %v, want a RejectedSpansError for 3 spans", err)
	}
	if len(rejected.Error()) > maxRecordedErrorBytes+64 {
		t.Fatalf("rejection text is %d bytes, want it bounded", len(rejected.Error()))
	}
}

func TestACollectorWithHugeErrorBodiesYieldsASmallExportError(t *testing.T) {
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(strings.Repeat("e", 4<<20)))
	}))
	t.Cleanup(srv.Close)
	exp := newTestOTLPExporter(t, srv.URL)

	err := exp.ExportTracesContext(context.Background(), paddedTraces(12, 200<<10))
	if err == nil {
		t.Fatal("a 400 must fail the export")
	}
	if posts.Load() < 2 {
		t.Fatalf("collector saw %d posts, want several batches", posts.Load())
	}
	if len(err.Error()) > 8<<10 {
		t.Fatalf("export error text is %d bytes for %d refused posts, want it bounded", len(err.Error()), posts.Load())
	}
}

func TestA2xxWithAnUnreadableAnswerIsDelivered(t *testing.T) {
	for name, answer := range map[string]struct {
		contentType string
		body        string
	}{
		"json text":     {contentType: "application/json", body: "OK"},
		"bad protobuf":  {contentType: "application/x-protobuf", body: "\xff\xff\xff"},
		"oversize body": {contentType: "application/json", body: strings.Repeat(" ", 4<<20+1)},
	} {
		t.Run(name, func(t *testing.T) {
			var posts atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				posts.Add(1)
				w.Header().Set("Content-Type", answer.contentType)
				_, _ = w.Write([]byte(answer.body))
			}))
			t.Cleanup(srv.Close)
			exp := newTestOTLPExporter(t, srv.URL)

			if err := exp.ExportTracesContext(context.Background(), paddedTraces(3, 10)); err != nil {
				t.Fatalf("the collector took the request, yet the export failed: %v", err)
			}
			if !exp.unreadableAnswerLogged.Load() {
				t.Fatal("the unreadable answer was not logged")
			}
			if err := exp.ExportTracesContext(context.Background(), paddedTraces(3, 10)); err != nil {
				t.Fatalf("second export failed: %v", err)
			}
			if posts.Load() != 2 {
				t.Fatalf("collector saw %d posts, want one per export", posts.Load())
			}
		})
	}
}

func TestAnErrorStatusIsStillAFailureWhenTheAnswerIsUnreadable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("down"))
	}))
	t.Cleanup(srv.Close)
	exp := newTestOTLPExporter(t, srv.URL)

	err := exp.ExportTracesContext(context.Background(), paddedTraces(2, 10))
	var partial *PartialExportError
	if !errors.As(err, &partial) || len(partial.FailedTraces) != 2 {
		t.Fatalf("err = %v, want both traces scheduled for retry", err)
	}
	if exp.unreadableAnswerLogged.Load() {
		t.Fatal("a 503 was taken for an accepted request")
	}
}

func pointsIntoText(s, block string) bool {
	if s == "" || block == "" {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(block)))
	p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return p >= start && p < start+uintptr(len(block))
}
