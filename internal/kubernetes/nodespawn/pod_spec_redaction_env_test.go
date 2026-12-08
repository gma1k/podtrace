package nodespawn

import "testing"

var redactionAndCgroupSettings = map[string]string{
	"PODTRACE_REDACT_PII":         "true",
	"PODTRACE_REDACT_DNS_NAMES":   "true",
	"PODTRACE_ALLOW_BROAD_CGROUP": "1",
	"PODTRACE_ALLOW_ROOT_CGROUP":  "1",
	"PODTRACE_LOG_LEVEL":          "debug",
}

func TestBuildPodSpec_ForwardsRedactionAndCgroupOverrides(t *testing.T) {
	for name, value := range redactionAndCgroupSettings {
		t.Setenv(name, value)
	}
	pod, err := BuildPodSpec(baseOpts())
	if err != nil {
		t.Fatalf("BuildPodSpec: %v", err)
	}
	got := map[string]string{}
	for _, e := range pod.Spec.Containers[0].Env {
		got[e.Name] = e.Value
	}
	for name, value := range redactionAndCgroupSettings {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
}

func TestForwardsEnvNamesOnlyTheCopiedSettings(t *testing.T) {
	for name := range redactionAndCgroupSettings {
		if !ForwardsEnv(name) {
			t.Errorf("%s is copied but ForwardsEnv says it is not", name)
		}
	}
	for _, name := range []string{"PODTRACE_REDACT_CUSTOM_RULES", "PODTRACE_PROC_BASE", "PODTRACE_INSPECTIONS"} {
		if ForwardsEnv(name) {
			t.Errorf("%s reported as copied verbatim", name)
		}
	}
}
