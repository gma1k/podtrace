package operator

import (
	"testing"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestASessionPodDoesNotTakeTheAgentsPriorityClass(t *testing.T) {
	tc := &podtracev1alpha1.TracerConfig{Spec: podtracev1alpha1.TracerConfigSpec{
		Image: "ghcr.io/gma1k/podtrace:test",
		Agent: podtracev1alpha1.AgentSpec{PriorityClassName: "system-node-critical"},
	}}

	spec := buildSessionJobSpec(minimalSession(), tc, "node-a", sessionTargets{})
	if got := spec.Template.Spec.PriorityClassName; got != "" {
		t.Errorf("session pod priorityClassName = %q; a tenant's session could preempt other tenants' pods", got)
	}
}

func TestASessionPodRunsAtTheSessionPriorityClass(t *testing.T) {
	tc := &podtracev1alpha1.TracerConfig{Spec: podtracev1alpha1.TracerConfigSpec{
		Image:   "ghcr.io/gma1k/podtrace:test",
		Agent:   podtracev1alpha1.AgentSpec{PriorityClassName: "system-node-critical"},
		Session: podtracev1alpha1.SessionRuntimeSpec{PriorityClassName: "podtrace-session"},
	}}

	spec := buildSessionJobSpec(minimalSession(), tc, "node-a", sessionTargets{})
	if got := spec.Template.Spec.PriorityClassName; got != "podtrace-session" {
		t.Errorf("session pod priorityClassName = %q, want podtrace-session", got)
	}
}
