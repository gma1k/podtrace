package nodespawn

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	pkgkube "github.com/gma1k/podtrace/internal/kubernetes"
)

func TestResolvedTargetsCarryTheirPodUID(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "api-0", UID: "uid-now"},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
			{Name: "app", ContainerID: "containerd://aaa", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
		}},
	}
	got, err := ResolveTargetNodes(context.Background(), fake.NewClientset(pod), pkgkube.TargetSelection{
		Pods: []string{"ns1/api-0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	refs := got.ByNode["node-1"]
	if len(refs) != 1 || refs[0].UID != "uid-now" {
		t.Fatalf("refs = %+v, want api-0 with its UID", refs)
	}
}
