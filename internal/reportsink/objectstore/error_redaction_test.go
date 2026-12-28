package objectstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
)

const uploadCapability = "ABPtcPsecretsession"

func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = stderr }()
	logged := make(chan string)
	go func() {
		out, _ := io.ReadAll(r)
		logged <- string(out)
	}()
	run()
	_ = w.Close()
	return <-logged
}

func transportError(rawURL string) error {
	return &url.Error{Op: "Put", URL: rawURL, Err: syscall.ECONNRESET}
}

func TestAFailedResumableUploadKeepsItsSessionURISecret(t *testing.T) {
	chunks := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("upload_id") == "" {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", srv.URL+"/upload/storage/v1/b/bucket/o?uploadType=resumable&upload_id="+uploadCapability)
			return
		}
		chunks++
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = conn.Write([]byte("not http\r\n\r\n"))
		_ = conn.Close()
	}))
	defer srv.Close()

	var uploadErr error
	logged := captureStderr(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		sink, err := New(ctx, Config{
			URI:         "gs://bucket/report.txt",
			Credentials: map[string][]byte{gcsSecretKeyEndpoint: []byte(srv.URL + "/storage/v1/")},
			Policy:      CredentialPolicy{EndpointAllowlist: []string{"127.0.0.1"}},
		})
		if err != nil {
			uploadErr = err
			return
		}
		_, uploadErr = sink.Upload(ctx, "", "text/plain", bytes.NewReader(make([]byte, 17<<20)))
		_ = sink.Close()
	})
	if chunks == 0 {
		t.Fatalf("no chunk was sent to the session URI: %v", uploadErr)
	}
	if uploadErr == nil {
		t.Fatal("the upload succeeded")
	}
	if !strings.Contains(uploadErr.Error(), "/upload/storage/v1/b/bucket/o") {
		t.Fatalf("the error does not name the failed request: %v", uploadErr)
	}
	for name, text := range map[string]string{"log": logged, "returned error": uploadErr.Error()} {
		if strings.Contains(text, uploadCapability) {
			t.Errorf("%s holds the session's upload_id: %s", name, text)
		}
	}
}

func TestTheGCSRetryLogNamesTheRequestWithoutItsCredentials(t *testing.T) {
	logged := captureStderr(t, func() {
		if !loggingGCSShouldRetry(transportError("https://storage.googleapis.com/upload/b/o?upload_id=" + uploadCapability)) {
			t.Error("a reset connection must still be retried")
		}
	})
	if strings.Contains(logged, uploadCapability) {
		t.Fatalf("retry log holds the upload_id: %s", logged)
	}
	if !strings.Contains(logged, "storage.googleapis.com/upload/b/o") || !strings.Contains(logged, "connection reset") {
		t.Fatalf("retry log lost the request or its failure: %s", logged)
	}
}

type failingTransport struct{ err error }

func (f failingTransport) Do(*http.Request) (*http.Response, error) { return nil, f.err }

func TestTheAzureRetryLogHidesASASTokenInTheError(t *testing.T) {
	logged := captureStderr(t, func() {
		pipeline := runtime.NewPipeline("test", "v0", runtime.PipelineOptions{PerRetry: []policy.Policy{newAzureRetryLogPolicy()}},
			&policy.ClientOptions{
				Retry:     policy.RetryOptions{MaxRetries: -1},
				Transport: failingTransport{transportError("https://acct.example/c/k?sig=" + uploadCapability)},
			})
		req, err := runtime.NewRequest(context.Background(), http.MethodPut, "https://acct.example/c/k?sig="+uploadCapability)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := pipeline.Do(req); err == nil {
			t.Error("the request succeeded")
		}
	})
	if !strings.Contains(logged, "connection reset") || strings.Contains(logged, uploadCapability) {
		t.Fatalf("azure retry log: %s", logged)
	}
}

func TestTheDefaultRetryLoggerRedactsItsError(t *testing.T) {
	logged := captureStderr(t, func() {
		defaultRetryLogger{}.OnAttempt("s3", "PUT", "https://b.example/k", 0, 1, time.Second, transportError("https://b.example/k?X-Amz-Signature="+uploadCapability))
		defaultRetryLogger{}.OnAttempt("s3", "PUT", "https://b.example/k", 200, 2, time.Second, nil)
	})
	if strings.Contains(logged, uploadCapability) || !strings.Contains(logged, `"error":""`) {
		t.Fatalf("retry log: %s", logged)
	}
}

type failingSink struct{ err error }

func (f failingSink) Upload(context.Context, string, string, io.Reader) (string, error) {
	return "", f.err
}

func (f failingSink) Close() error { return f.err }

func TestARedactedSinkErrorStillUnwraps(t *testing.T) {
	sink := redactingSink{failingSink{transportError("https://user:pw@b.example/k?sig=" + uploadCapability)}}
	_, err := sink.Upload(context.Background(), "", "", nil)
	for _, got := range []error{err, sink.Close()} {
		if !errors.Is(got, syscall.ECONNRESET) {
			t.Fatalf("%v no longer unwraps to its cause", got)
		}
		if strings.Contains(got.Error(), uploadCapability) || strings.Contains(got.Error(), "pw") {
			t.Fatalf("error leaks a credential: %v", got)
		}
	}
	if err := (redactingSink{failingSink{}}).Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
}

func TestAnUnparseableURLInAnErrorIsHidden(t *testing.T) {
	got := redactErrorText(errors.New("get https://b.example/%zz?sig=" + uploadCapability + " failed"))
	if got != "get [invalid-url] failed" {
		t.Fatalf("text = %q", got)
	}
}
