package otlpresponse

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
)

// MaxErrorBodyBytes bounds how much of a non-2xx answer the OTLP/HTTP
// client reads.
const MaxErrorBodyBytes = 1 << 10

// Recorder records the HTTP status the collector answered an OTLP export
// with. The OTLP client folds most statuses into error text.
type Recorder struct {
	status atomic.Int32
}

// Status returns the status of the last answer, or 0 when there was none.
func (r *Recorder) Status() int {
	if r == nil {
		return 0
	}
	return int(r.status.Load())
}

// Accepted reports whether the collector answered with a 2xx: it took the
// request, so its spans are delivered even when the answer's body cannot
// be read.
func (r *Recorder) Accepted() bool {
	status := r.Status()
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

// HTTP status codes are three digits (RFC 9110 section 15).
const (
	minHTTPStatusCode = 100
	maxHTTPStatusCode = 999
)

// record keeps code when it is a valid HTTP status; anything else is not a
// status the collector can have answered with, so it is left unrecorded.
func (r *Recorder) record(code int) {
	if code < minHTTPStatusCode || code > maxHTTPStatusCode {
		return
	}
	r.status.Store(int32(code))
}

type recorderKey struct{}

// WithRecorder returns a context whose requests record their answer's
// status in r, when they go through a Transport.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	return context.WithValue(ctx, recorderKey{}, r)
}

// Transport wraps base so each answer's status lands in the Recorder of the
// request's context, and a non-2xx body is cut to MaxErrorBodyBytes.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return transport{base: base}
}

type transport struct {
	base http.RoundTripper
}

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp == nil {
		return resp, err
	}
	if r, ok := req.Context().Value(recorderKey{}).(*Recorder); ok {
		r.record(resp.StatusCode)
	}
	if resp.Body != nil && (resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices) {
		resp.Body = cappedBody{Reader: io.LimitReader(resp.Body, MaxErrorBodyBytes), Closer: resp.Body}
		if resp.ContentLength > MaxErrorBodyBytes {
			resp.ContentLength = -1
		}
	}
	return resp, err
}

type cappedBody struct {
	io.Reader
	io.Closer
}
