package nodespawn

import (
	"regexp"
	"testing"
)

func TestBuildPodSpec_ForwardsExporterEgressEnvironment(t *testing.T) {
	want := map[string]string{
		"PODTRACE_EXPORTER_INSECURE":      "1",
		"PODTRACE_EXPORTER_BLOCK_PRIVATE": "true",
		"PODTRACE_EGRESS_NO_PROXY":        ".svc",
	}
	for k, v := range want {
		t.Setenv(k, v)
	}

	pod, err := BuildPodSpec(baseOpts())
	if err != nil {
		t.Fatalf("BuildPodSpec: %v", err)
	}
	got := map[string]string{}
	for _, e := range pod.Spec.Containers[0].Env {
		got[e.Name] = e.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestBuildPodSpec_NeverCopiesAProxyURLIntoThePodSpec(t *testing.T) {
	t.Setenv("PODTRACE_EGRESS_HTTP_PROXY", "http://user:s3cr3t@proxy:3128")
	t.Setenv("PODTRACE_EGRESS_HTTPS_PROXY", "http://user:s3cr3t@proxy:3129")
	opts := baseOpts()
	opts.SecretEnv = map[string]string{"PODTRACE_EGRESS_HTTPS_PROXY": "http://user:s3cr3t@proxy:3129"}

	pod, err := BuildPodSpec(opts)
	if err != nil {
		t.Fatalf("BuildPodSpec: %v", err)
	}
	sawSecretRef := false
	for _, e := range pod.Spec.Containers[0].Env {
		if e.Value != "" && (e.Name == "PODTRACE_EGRESS_HTTP_PROXY" || e.Name == "PODTRACE_EGRESS_HTTPS_PROXY") {
			t.Errorf("%s copied into the pod spec as %q", e.Name, e.Value)
		}
		if e.Name == "PODTRACE_EGRESS_HTTPS_PROXY" && e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			sawSecretRef = true
		}
	}
	if !sawSecretRef {
		t.Error("PODTRACE_EGRESS_HTTPS_PROXY is not read from the spawn Secret")
	}
}

func TestNoCredentialShapedSettingIsCopiedIntoThePodSpec(t *testing.T) {
	credentialShaped := regexp.MustCompile(`(ENDPOINT|_KEY|TOKEN|PASSWORD|SECRET|_RULES|_HTTPS?_PROXY)$`)
	for _, name := range passthroughEnv {
		if credentialShaped.MatchString(name) {
			t.Errorf("%s may carry a credential but is copied into the pod spec as plain env", name)
		}
	}
}
