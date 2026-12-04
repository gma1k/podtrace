package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
)

func withLookupError(t *testing.T, proxyURL string, lookupErr error) {
	t.Helper()
	origProxy, origLookup := proxyFromEnvironment, lookupIPAddr
	t.Cleanup(func() { proxyFromEnvironment, lookupIPAddr = origProxy, origLookup })
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return url.Parse(proxyURL) }
	lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) { return nil, lookupErr }
}

var nxdomain = &net.DNSError{Err: "no such host", Name: "split-horizon.corp.test", IsNotFound: true}

func TestAProxiedTargetThatDoesNotResolveHereIsRefusedAsBlocked(t *testing.T) {
	proxy, hits := newRecordingProxy(t)
	withLookupError(t, proxy.URL, nxdomain)

	_, err := HardenedClient(5 * time.Second).Get("http://split-horizon.corp.test/v1/traces")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "resolveTargetsAtProxy") {
		t.Fatalf("GET = %v, want a blocked refusal that names the opt-out", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the proxy received %d requests for a target the guard could not check", hits.Load())
	}
}

func TestAProxiedTargetWhoseLookupFailsIsRefusedForThisAttemptOnly(t *testing.T) {
	proxy, hits := newRecordingProxy(t)
	withLookupError(t, proxy.URL, &net.DNSError{Err: "i/o timeout", Name: "collector.corp.test", IsTimeout: true})

	_, err := HardenedClient(5 * time.Second).Get("http://collector.corp.test/v1/traces")
	if err == nil || errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "looking up the name") {
		t.Fatalf("GET = %v, want a retryable refusal", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the proxy received %d requests", hits.Load())
	}
}

func TestTheOptOutLetsTheProxyResolveTheTarget(t *testing.T) {
	t.Setenv(config.EnvEgressProxyResolvesTargets, "true")
	proxy, hits := newRecordingProxy(t)
	withLookupError(t, proxy.URL, nxdomain)

	resp, err := HardenedClient(5 * time.Second).Get("http://split-horizon.corp.test/v1/traces")
	if err != nil {
		t.Fatalf("GET with resolveTargetsAtProxy: %v", err)
	}
	_ = resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("proxy hits = %d, want 1", hits.Load())
	}
}

func TestTheOptOutStillRefusesANameThatResolvesToMetadata(t *testing.T) {
	t.Setenv(config.EnvEgressProxyResolvesTargets, "true")
	proxy, hits := newRecordingProxy(t)
	withProxy(t, proxy.URL, map[string]string{"metadata.attacker.test": "169.254.169.254"})

	if _, err := HardenedClient(5 * time.Second).Get("http://metadata.attacker.test/"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("GET = %v, want the resolved metadata address refused", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("proxy hits = %d", hits.Load())
	}
}

func TestAProxiedGRPCTargetThatDoesNotResolveHereIsRefused(t *testing.T) {
	withLookupError(t, "http://127.0.0.1:1", nxdomain)
	if _, err := DialGRPC(context.Background(), "split-horizon.corp.test:4317"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("DialGRPC = %v, want a blocked refusal", err)
	}
}
