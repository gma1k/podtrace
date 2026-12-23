package main

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
)

func spawnFlagsCommand(t *testing.T, set map[string]string) *cobra.Command {
	t.Helper()
	for _, name := range secretForwardedEnv {
		t.Setenv(name, "")
	}
	cmd := &cobra.Command{Use: "podtrace"}
	for _, name := range []string{"tracing-otlp-endpoint", "tracing-jaeger-endpoint", "tracing-splunk-endpoint", "tracing-splunk-token", "kubeconfig", "context", "filter"} {
		cmd.Flags().String(name, "", "")
	}
	for name, value := range set {
		if err := cmd.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	return cmd
}

func TestCredentialsInEndpointsReachTheSpawnPodOnlyThroughItsSecret(t *testing.T) {
	cmd := spawnFlagsCommand(t, map[string]string{
		"tracing-otlp-endpoint":   "https://user:s3cr3t@otel.example:4318",
		"tracing-jaeger-endpoint": "https://ingest.example/v1/traces?api-key=k3y",
		"tracing-splunk-endpoint": "https://splunk.example:8088/services/collector/t0ken",
	})
	secretEnv := credentialFlags(cmd)
	want := map[string]string{
		"PODTRACE_OTLP_ENDPOINT":   "https://user:s3cr3t@otel.example:4318",
		"PODTRACE_JAEGER_ENDPOINT": "https://ingest.example/v1/traces?api-key=k3y",
		"PODTRACE_SPLUNK_ENDPOINT": "https://splunk.example:8088/services/collector/t0ken",
	}
	if len(secretEnv) != len(want) {
		t.Fatalf("secret env = %v, want %v", secretEnv, want)
	}
	for k, v := range want {
		if secretEnv[k] != v {
			t.Errorf("%s = %q, want %q", k, secretEnv[k], v)
		}
	}

	args := strings.Join(newChildArgsBuilder(cmd, false, secretEnv)("node-1", []nodespawn.PodRef{
		{Namespace: "ns", Name: "p", ContainerID: "abc", ContainerName: "app"},
	}), " ")
	for _, secret := range []string{"s3cr3t", "k3y", "t0ken", "endpoint="} {
		if strings.Contains(args, secret) {
			t.Errorf("%q reached the spawn pod's args: %s", secret, args)
		}
	}
}

func TestAPlainEndpointAlsoTravelsThroughTheSecret(t *testing.T) {
	cmd := spawnFlagsCommand(t, map[string]string{"tracing-otlp-endpoint": "otel.example:4318"})
	secretEnv := credentialFlags(cmd)
	if secretEnv["PODTRACE_OTLP_ENDPOINT"] != "otel.example:4318" || len(secretEnv) != 1 {
		t.Fatalf("secret env = %v", secretEnv)
	}
	args := strings.Join(newChildArgsBuilder(cmd, false, secretEnv)("node-1", nil), " ")
	if strings.Contains(args, "tracing-otlp-endpoint") {
		t.Errorf("the endpoint reached the args: %s", args)
	}
}

func TestAnEmptyEndpointMovesNothing(t *testing.T) {
	cmd := spawnFlagsCommand(t, map[string]string{"tracing-otlp-endpoint": "  "})
	if secretEnv := credentialFlags(cmd); len(secretEnv) != 0 {
		t.Fatalf("secret env = %v, want empty", secretEnv)
	}
}

func TestWorkstationOnlyFlagsAreNotPassedToTheSpawnPod(t *testing.T) {
	cmd := spawnFlagsCommand(t, map[string]string{
		"kubeconfig":           "/home/me/.kube/prod",
		"context":              "prod",
		"tracing-splunk-token": "hec",
		"filter":               "dns",
	})
	args := strings.Join(newChildArgsBuilder(cmd, false, nil)("node-1", nil), " ")
	for _, flag := range []string{"--kubeconfig", "--context", "--tracing-splunk-token"} {
		if strings.Contains(args, flag) {
			t.Errorf("%s reached the spawn pod's args: %s", flag, args)
		}
	}
	if !strings.Contains(args, "--filter=dns") {
		t.Errorf("a trace flag was dropped: %s", args)
	}
}

func TestProxyCredentialsReachTheSpawnPodOnlyThroughItsSecret(t *testing.T) {
	cmd := spawnFlagsCommand(t, nil)
	t.Setenv("PODTRACE_EGRESS_HTTP_PROXY", " http://user:s3cr3t@proxy.corp:3128 ")
	t.Setenv("PODTRACE_EGRESS_HTTPS_PROXY", "http://user:s3cr3t@proxy.corp:3129")
	secretEnv := credentialFlags(cmd)
	if secretEnv["PODTRACE_EGRESS_HTTP_PROXY"] != "http://user:s3cr3t@proxy.corp:3128" ||
		secretEnv["PODTRACE_EGRESS_HTTPS_PROXY"] != "http://user:s3cr3t@proxy.corp:3129" {
		t.Fatalf("secret env = %v", secretEnv)
	}
	if unforwarded := unforwardedEnv([]string{"PODTRACE_EGRESS_HTTP_PROXY=x", "PODTRACE_EGRESS_HTTPS_PROXY=x"}); len(unforwarded) != 0 {
		t.Fatalf("proxy settings reported as not forwarded: %v", unforwarded)
	}
}

func TestNoSettingIsBothCopiedIntoThePodSpecAndSentThroughTheSecret(t *testing.T) {
	for _, name := range secretForwardedEnv {
		if nodespawn.ForwardsEnv(name) {
			t.Errorf("%s is both copied into the pod spec and sent through the Secret", name)
		}
	}
}
