package objectstore

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

func TestTheUnauthenticatedEndpointWarningHidesTheEndpointsCredentials(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = stderr })

	_, _ = newGCSSink(context.Background(), Config{
		URI: "gs://bucket/reports/",
		Credentials: map[string][]byte{
			gcsSecretKeyEndpoint: []byte("https://tenant:s3cret@fake-gcs.example:4443/storage/v1/?token=abc"),
		},
	}, destination{bucket: "bucket"})
	_ = w.Close()
	os.Stderr = stderr
	out, _ := io.ReadAll(r)

	logged := string(out)
	if !strings.Contains(logged, "WITHOUT AUTHENTICATION") {
		t.Fatalf("no unauthenticated-endpoint warning logged: %q", logged)
	}
	for _, secret := range []string{"tenant", "s3cret", "token=abc"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("warning leaks %q from the endpoint: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "fake-gcs.example") {
		t.Fatalf("warning no longer names the endpoint host: %s", logged)
	}
}
