package exporter

import (
	"strings"
	"testing"
)

func TestSessionExporterAcceptsBareIPLiteralEndpoint(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:4318": "http://127.0.0.1:4318",
		"[::1]:4318":     "http://[::1]:4318",
	}
	for endpoint, want := range cases {
		got, err := validateExporterEndpoint(endpoint, "")
		if err != nil {
			t.Errorf("%s rejected: %v", endpoint, err)
			continue
		}
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s normalised to %q, want prefix %q", endpoint, got, want)
		}
	}
}

func TestOTLPHTTPAcceptsBareIPLiteralEndpoint(t *testing.T) {
	got, insecure, err := normalizeOTLPHTTPEndpoint("[::1]:4318")
	if err != nil {
		t.Fatalf("rejected: %v", err)
	}
	if !insecure || !strings.HasPrefix(got, "http://[::1]:4318") {
		t.Fatalf("got %q insecure=%v", got, insecure)
	}
}

func TestMalformedEndpointWithSchemeIsNotRewritten(t *testing.T) {
	if _, err := validateExporterEndpoint("http://[::1", ""); err == nil {
		t.Fatal("a malformed endpoint with a scheme was accepted")
	}
	if _, _, err := normalizeOTLPHTTPEndpoint("http://[::1"); err == nil {
		t.Fatal("a malformed OTLP endpoint with a scheme was accepted")
	}
}
