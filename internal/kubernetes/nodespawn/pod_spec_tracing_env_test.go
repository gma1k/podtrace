package nodespawn

import "testing"

var tracingToggles = map[string]string{
	"PODTRACE_TRACING_ENABLED":                "true",
	"PODTRACE_TRACING_SAMPLE_RATE":            "0.25",
	"PODTRACE_TRACING_SYNTHESIZE_SPANS":       "true",
	"PODTRACE_TRACING_EXPORT_UNSAMPLED_SPANS": "true",
	"PODTRACE_TRACING_EXPORTER_TIMEOUT":       "20s",
	"PODTRACE_CAPTURE_HEADERS":                "x-request-id",
}

func TestBuildPodSpec_ForwardsTracingEnvironment(t *testing.T) {
	for name, value := range tracingToggles {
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
	for name, value := range tracingToggles {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
}

func TestBuildPodSpec_OmitsUnsetTracingEnvironment(t *testing.T) {
	for name := range tracingToggles {
		t.Setenv(name, "")
	}

	pod, err := BuildPodSpec(baseOpts())
	if err != nil {
		t.Fatalf("BuildPodSpec: %v", err)
	}
	for _, e := range pod.Spec.Containers[0].Env {
		if _, ok := tracingToggles[e.Name]; ok {
			t.Fatalf("%s forwarded although unset", e.Name)
		}
	}
}
