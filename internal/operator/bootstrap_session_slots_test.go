package operator

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestABootstrapBoundsSessionsPerNodeLikeTheChart(t *testing.T) {
	values := loadChartValues(t)
	tc := NewBootstrapTracerConfig("default", "img", "podtrace-system")
	if tc.Spec.MaxConcurrentSessionsPerNode != values.Session.MaxConcurrentSessionsPerNode {
		t.Errorf("maxConcurrentSessionsPerNode = %d, chart values.yaml says %d; an OLM or raw install would let one tenant start any number of privileged session pods per node",
			tc.Spec.MaxConcurrentSessionsPerNode, values.Session.MaxConcurrentSessionsPerNode)
	}
	if tc.Spec.MaxConcurrentSessionsPerNode == 0 {
		t.Error("the bootstrap TracerConfig leaves session slots per node unbounded")
	}
}

func TestTheChartGivesSessionsNoPriorityClassByDefault(t *testing.T) {
	if got := loadChartValues(t).Session.PriorityClassName; got != "" {
		t.Errorf("session.priorityClassName = %q; a tenant's session would preempt other workloads by default", got)
	}
	if got := NewBootstrapTracerConfig("default", "img", "podtrace-system").Spec.Session.PriorityClassName; got != "" {
		t.Errorf("bootstrap session priorityClassName = %q, want empty", got)
	}
}

func TestAnUnboundedOldBootstrapGetsTheSessionSlotBound(t *testing.T) {
	got, changed := adoptBootstrapDefaults(legacyBootstrapped("ghcr.io/gma1k/podtrace:old"), desiredBootstrap())
	if !changed {
		t.Fatal("nothing changed on an object an older operator created")
	}
	if got.Spec.MaxConcurrentSessionsPerNode != defaultMaxConcurrentSessionsPerNode {
		t.Errorf("maxConcurrentSessionsPerNode = %d, want %d", got.Spec.MaxConcurrentSessionsPerNode, defaultMaxConcurrentSessionsPerNode)
	}
}

func TestASessionSlotBoundTheUserChangedIsKept(t *testing.T) {
	existing := desiredBootstrap()
	existing.Spec.MaxConcurrentSessionsPerNode = 8
	existing.ManagedFields = []metav1.ManagedFieldsEntry{
		managedBy(bootstrapFieldManager, `{"f:spec":{"f:image":{}}}`),
		managedBy("kubectl-edit", `{"f:spec":{"f:maxConcurrentSessionsPerNode":{}}}`),
	}

	got, _ := adoptBootstrapDefaults(existing, desiredBootstrap())
	if got.Spec.MaxConcurrentSessionsPerNode != 8 {
		t.Errorf("maxConcurrentSessionsPerNode = %d; the user's value was overwritten", got.Spec.MaxConcurrentSessionsPerNode)
	}
}

func TestASessionSlotBoundTheUserRemovedStaysRemoved(t *testing.T) {
	existing := desiredBootstrap()
	existing.Spec.MaxConcurrentSessionsPerNode = 0
	existing.ManagedFields = []metav1.ManagedFieldsEntry{managedBy(bootstrapFieldManager, `{"f:spec":{"f:image":{}}}`)}

	got, _ := adoptBootstrapDefaults(existing, desiredBootstrap())
	if got.Spec.MaxConcurrentSessionsPerNode != 0 {
		t.Errorf("maxConcurrentSessionsPerNode = %d; the user removed the bound and the operator put it back", got.Spec.MaxConcurrentSessionsPerNode)
	}
}
