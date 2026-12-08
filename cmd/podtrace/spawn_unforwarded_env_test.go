package main

import (
	"slices"
	"strings"
	"testing"
)

func TestCustomRedactionRulesReachTheSpawnPodOnlyThroughItsSecret(t *testing.T) {
	cmd := spawnFlagsCommand(t, nil)
	t.Setenv("PODTRACE_REDACT_CUSTOM_RULES", `customer-[0-9]+=>[CUSTOMER]`)
	secretEnv := credentialFlags(cmd)
	if secretEnv["PODTRACE_REDACT_CUSTOM_RULES"] != `customer-[0-9]+=>[CUSTOMER]` {
		t.Fatalf("secret env = %v", secretEnv)
	}
	args := strings.Join(newChildArgsBuilder(cmd, false, secretEnv)("node-1", nil), " ")
	if strings.Contains(args, "customer-") {
		t.Errorf("the rules reached the args: %s", args)
	}
}

func TestUnforwardedEnvNamesOnlySettingsThePodMisses(t *testing.T) {
	environ := []string{
		"PODTRACE_INSPECTIONS=true",
		"PODTRACE_ALERTING_ENABLED=true",
		"PODTRACE_ALERTING_ENABLED=true",
		"PODTRACE_REDACT_PII=true",
		"PODTRACE_REDACT_CUSTOM_RULES=x=>y",
		"PODTRACE_OTLP_ENDPOINT=https://collector",
		"PODTRACE_SPLUNK_TOKEN=hec",
		"PODTRACE_SPAWN_NAMESPACE=tools",
		"PODTRACE_IMAGE=registry/podtrace:dev",
		"PODTRACE_PROFILING_ENABLED=",
		"PODTRACE_MALFORMED",
		"HOME=/home/me",
	}
	got := unforwardedEnv(environ)
	want := []string{"PODTRACE_ALERTING_ENABLED", "PODTRACE_INSPECTIONS"}
	if !slices.Equal(got, want) {
		t.Errorf("unforwarded = %v, want %v", got, want)
	}
}

func TestWarnUnforwardedEnvToleratesAnEnvironmentWithNothingToReport(t *testing.T) {
	warnUnforwardedEnv([]string{"PODTRACE_REDACT_PII=true", "PATH=/usr/bin"})
	warnUnforwardedEnv([]string{"PODTRACE_INSPECTIONS=true"})
}
