package nodespawn

import "testing"

func TestTheSpawnPodMountsATokenOnlyForANamedServiceAccount(t *testing.T) {
	base := PodSpecOptions{Namespace: "podtrace-cli", NodeName: "node-1", Image: "ghcr.io/gma1k/podtrace:test"}

	pod, err := BuildPodSpec(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := pod.Spec.AutomountServiceAccountToken; got == nil || *got {
		t.Fatalf("automountServiceAccountToken = %v, want false without a named ServiceAccount", got)
	}
	if pod.Spec.ServiceAccountName != "" {
		t.Fatalf("serviceAccountName = %q, want empty", pod.Spec.ServiceAccountName)
	}

	named := base
	named.ServiceAccountName = "podtrace-cli"
	pod, err = BuildPodSpec(named)
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.AutomountServiceAccountToken != nil {
		t.Fatalf("automountServiceAccountToken = %v, want unset so the named ServiceAccount's token mounts", *pod.Spec.AutomountServiceAccountToken)
	}
	if pod.Spec.ServiceAccountName != "podtrace-cli" {
		t.Fatalf("serviceAccountName = %q", pod.Spec.ServiceAccountName)
	}
}
