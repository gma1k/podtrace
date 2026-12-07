package main

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
)

func TestExportersConfiguredInTheEnvironmentReachTheSpawnPodThroughItsSecret(t *testing.T) {
	cmd := spawnFlagsCommand(t, nil)
	t.Setenv("PODTRACE_DATADOG_ENDPOINT", "http://datadog-agent:8126/v0.4/traces")
	t.Setenv("PODTRACE_DATADOG_API_KEY", "dd-k3y")
	t.Setenv("PODTRACE_ZIPKIN_ENDPOINT", " http://zipkin:9411/api/v2/spans ")
	t.Setenv("PODTRACE_OTLP_ENDPOINT", "https://user:s3cr3t@otel.example:4318")

	secretEnv := credentialFlags(cmd)
	want := map[string]string{
		"PODTRACE_DATADOG_ENDPOINT": "http://datadog-agent:8126/v0.4/traces",
		"PODTRACE_DATADOG_API_KEY":  "dd-k3y",
		"PODTRACE_ZIPKIN_ENDPOINT":  "http://zipkin:9411/api/v2/spans",
		"PODTRACE_OTLP_ENDPOINT":    "https://user:s3cr3t@otel.example:4318",
	}
	if len(secretEnv) != len(want) {
		t.Fatalf("secret env = %v, want %v", secretEnv, want)
	}
	for k, v := range want {
		if secretEnv[k] != v {
			t.Errorf("%s = %q, want %q", k, secretEnv[k], v)
		}
	}
	args := strings.Join(newChildArgsBuilder(cmd, false, secretEnv)("node-1", []nodespawn.PodRef{{Namespace: "ns", Name: "p"}}), " ")
	for _, secret := range []string{"dd-k3y", "s3cr3t"} {
		if strings.Contains(args, secret) {
			t.Errorf("%q reached the spawn pod's args: %s", secret, args)
		}
	}
}

func TestAnEndpointFlagWinsOverTheEnvironment(t *testing.T) {
	cmd := spawnFlagsCommand(t, map[string]string{"tracing-otlp-endpoint": "https://flag.example:4318"})
	t.Setenv("PODTRACE_OTLP_ENDPOINT", "https://env.example:4318")

	if got := credentialFlags(cmd)["PODTRACE_OTLP_ENDPOINT"]; got != "https://flag.example:4318" {
		t.Fatalf("PODTRACE_OTLP_ENDPOINT = %q, want the flag's value", got)
	}
}
