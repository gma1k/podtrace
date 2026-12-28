package profiling

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNoResultIsAnEmpty204(t *testing.T) {
	for name, serve := range map[string]http.HandlerFunc{
		"one pod":   NewHandler("10.0.0.1", nil).HTTPResult,
		"many pods": NewMultiHandler([]string{"10.0.0.1", "10.0.0.2"}, nil).HTTPResult,
	} {
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest(http.MethodGet, "/profile/result", nil))
		body, _ := io.ReadAll(rec.Body)
		if rec.Code != http.StatusNoContent || len(body) != 0 || rec.Header().Get("Content-Type") != "" {
			t.Errorf("%s: %d %q %q, want a bare 204", name, rec.Code, rec.Header().Get("Content-Type"), body)
		}
	}
}

func TestACPUProfileWithNoEndpointRearmsTheAutoTrigger(t *testing.T) {
	h := NewHandler("", nil)
	h.doProfile(context.Background(), ProfileCPU, 0)
	if !h.missedEndpoint.Load() {
		t.Fatal("a CPU fetch that found no endpoint was not noted")
	}
}
