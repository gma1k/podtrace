package otlpresponse

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResponseStatusIsRecordedOnlyForTheRequestsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: Transport(nil)}

	response := &Recorder{}
	req, _ := http.NewRequestWithContext(WithRecorder(context.Background(), response), http.MethodPost, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if response.Status() != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", response.Status())
	}

	unrelated, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, nil)
	resp, err = client.Do(unrelated)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var none *Recorder
	if none.Status() != 0 || none.Accepted() {
		t.Fatal("a nil recorder must report no status")
	}
}

type fixedAnswerTransport struct {
	code          int
	body          string
	contentLength int64
	err           error
}

func (f fixedAnswerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{StatusCode: f.code, Body: io.NopCloser(strings.NewReader(f.body)), ContentLength: f.contentLength, Request: req}, nil
}

func TestRecorderKeepsOnlyValidHTTPStatusCodes(t *testing.T) {
	cases := []struct {
		code int
		want int
	}{
		{code: 99, want: 0},
		{code: 100, want: 100},
		{code: 503, want: 503},
		{code: 999, want: 999},
		{code: 1000, want: 0},
		{code: -1, want: 0},
		{code: 1 << 40, want: 0},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.code), func(t *testing.T) {
			r := &Recorder{}
			req := httptest.NewRequest(http.MethodPost, "http://collector/v1/traces", nil)
			req = req.WithContext(WithRecorder(req.Context(), r))
			resp, err := Transport(fixedAnswerTransport{code: c.code}).RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			if resp.StatusCode != c.code {
				t.Fatalf("response status = %d, want %d passed through", resp.StatusCode, c.code)
			}
			if got := r.Status(); got != c.want {
				t.Fatalf("recorded status = %d, want %d", got, c.want)
			}
		})
	}
}

func TestAcceptedCoversExactlyTheSuccessStatuses(t *testing.T) {
	for code, want := range map[int]bool{0: false, 199: false, 200: true, 202: true, 299: true, 300: false, 400: false, 503: false} {
		r := &Recorder{}
		r.status.Store(int32(code))
		if got := r.Accepted(); got != want {
			t.Errorf("Accepted() for %d = %v, want %v", code, got, want)
		}
	}
}

func TestErrorAnswerBodyIsCutBeforeTheClientReadsIt(t *testing.T) {
	big := strings.Repeat("x", 4<<20)
	req := httptest.NewRequest(http.MethodPost, "http://collector/v1/traces", nil)
	resp, err := Transport(fixedAnswerTransport{code: http.StatusBadRequest, body: big, contentLength: int64(len(big))}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != MaxErrorBodyBytes {
		t.Fatalf("read %d bytes of the error body, want %d", len(body), MaxErrorBodyBytes)
	}
	if resp.ContentLength != -1 {
		t.Fatalf("ContentLength = %d, want -1 once the body is cut", resp.ContentLength)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestShortErrorAnswerKeepsItsLength(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://collector/v1/traces", nil)
	resp, err := Transport(fixedAnswerTransport{code: http.StatusUnauthorized, body: "bad token", contentLength: 9}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "bad token" || resp.ContentLength != 9 {
		t.Fatalf("body = %q length = %d, want the whole short body", body, resp.ContentLength)
	}
}

func TestSuccessAnswerBodyIsLeftWhole(t *testing.T) {
	big := strings.Repeat("y", 3*MaxErrorBodyBytes)
	req := httptest.NewRequest(http.MethodPost, "http://collector/v1/traces", nil)
	resp, err := Transport(fixedAnswerTransport{code: http.StatusOK, body: big}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if len(body) != len(big) {
		t.Fatalf("read %d bytes of a 2xx body, want all %d: a partial-success answer must not be cut", len(body), len(big))
	}
}

func TestTransportPassesATransportErrorThrough(t *testing.T) {
	r := &Recorder{}
	req := httptest.NewRequest(http.MethodPost, "http://collector/v1/traces", nil)
	req = req.WithContext(WithRecorder(req.Context(), r))
	refused := fmt.Errorf("connection refused")
	resp, err := Transport(fixedAnswerTransport{err: refused}).RoundTrip(req)
	if resp != nil || err != refused {
		t.Fatalf("RoundTrip = %v, %v; want nil, the transport error", resp, err)
	}
	if r.Status() != 0 {
		t.Fatalf("status = %d, want none recorded without an answer", r.Status())
	}
}
