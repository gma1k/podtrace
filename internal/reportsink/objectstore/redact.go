package objectstore

import (
	"context"
	"io"
	"net/url"

	"github.com/gma1k/podtrace/internal/alerting"
)

// redactURL strips userinfo, query and fragment before logging: presigned S3
// URLs, Azure SAS tokens and GCS resumable session URIs carry a credential in
// the query string, and it must not reach the sidecar's log.
func redactURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	if c.RawQuery != "" {
		c.RawQuery = "REDACTED"
	}
	c.Fragment = ""
	c.User = nil
	return c.String()
}

// redactErrorText returns err's text with every URL in it passed through
// redactURL. Transport errors name the URL they failed on.
func redactErrorText(err error) string {
	if err == nil {
		return ""
	}
	return alerting.RewriteURLsInText(err.Error(), func(raw string) string {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "[invalid-url]"
		}
		return redactURL(u)
	})
}

// redactedError presents err through redactErrorText.
type redactedError struct{ err error }

func (e redactedError) Error() string { return redactErrorText(e.err) }

func (e redactedError) Unwrap() error { return e.err }

func redactError(err error) error {
	if err == nil {
		return nil
	}
	return redactedError{err}
}

// redactingSink redacts the errors of the sink it wraps. The uploader prints
// them to its log, which also becomes the container's termination message.
type redactingSink struct{ inner Sink }

func (s redactingSink) Upload(ctx context.Context, keyHint, contentType string, body io.Reader) (string, error) {
	resolved, err := s.inner.Upload(ctx, keyHint, contentType, body)
	return resolved, redactError(err)
}

func (s redactingSink) Close() error { return redactError(s.inner.Close()) }
