package operator

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gma1k/podtrace/internal/podworkload"
)

func TestManagerOptionsCachesOnlyTheOperatorsObjectsOfTheKindsItCreates(t *testing.T) {
	got := managerOptions(DefaultOptions(), newOperatorScheme(t), http.NotFoundHandler())
	want := map[reflect.Type]bool{}
	for _, obj := range []client.Object{
		&appsv1.DaemonSet{}, &batchv1.Job{}, &corev1.ServiceAccount{},
		&rbacv1.Role{}, &rbacv1.RoleBinding{}, &rbacv1.ClusterRole{}, &rbacv1.ClusterRoleBinding{},
	} {
		want[reflect.TypeOf(obj)] = true
	}
	for obj, by := range got.Cache.ByObject {
		if !want[reflect.TypeOf(obj)] {
			continue
		}
		delete(want, reflect.TypeOf(obj))
		if by.Label == nil || by.Label.String() != LabelManagedBy+"="+ManagedByValue {
			t.Errorf("%T cache selector = %v, want %s=%s", obj, by.Label, LabelManagedBy, ManagedByValue)
		}
	}
	for kind := range want {
		t.Errorf("%v is cached cluster-wide", kind)
	}
}

func fatPod() *corev1.Pod {
	controller := true
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "checkout-7d9f8b6c5-abcde",
			Namespace:       "shop",
			UID:             "uid-pod",
			ResourceVersion: "42",
			Labels:          map[string]string{"app": "checkout"},
			Annotations:     map[string]string{"padding": strings.Repeat("x", 200*1024)},
			ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubelet"}},
			Finalizers:      []string{"example.com/hold"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "checkout-7d9f8b6c5", Controller: &controller}},
		},
		Spec: corev1.PodSpec{
			NodeName: "n1",
			InitContainers: []corev1.Container{{
				Name: reportUploaderContainerName, Image: "img",
				Env: []corev1.EnvVar{{Name: "BIG", Value: strings.Repeat("e", 64*1024)}},
			}},
			Containers: []corev1.Container{{
				Name: "agent", Image: "img", Command: []string{strings.Repeat("c", 64*1024)},
				Ports: []corev1.ContainerPort{{Name: agentInspectPortName, ContainerPort: 9091}},
			}},
			Volumes: []corev1.Volume{{Name: "data"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.0.0.7",
			Conditions: []corev1.PodCondition{{
				Type: corev1.PodReady, Status: corev1.ConditionTrue, Message: strings.Repeat("m", 4096),
			}},
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name: reportUploaderContainerName, RestartCount: 2,
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: "s3://bucket/report"}},
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "agent", Ready: true, Image: "img",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: `{"totalEvents":3}`}},
			}},
		},
	}
}

func TestTrimPodDropsWhatTheOperatorNeverReads(t *testing.T) {
	out, err := trimPod(fatPod())
	if err != nil {
		t.Fatal(err)
	}
	pod := out.(*corev1.Pod)
	if pod.Annotations != nil || pod.ManagedFields != nil || pod.Finalizers != nil || pod.Spec.Volumes != nil {
		t.Error("annotations, managedFields, finalizers or volumes were cached")
	}
	if pod.Spec.InitContainers[0].Env != nil || pod.Spec.Containers[0].Command != nil || pod.Spec.Containers[0].Image != "" {
		t.Error("container environment, command or image was cached")
	}
	if pod.Status.Conditions[0].Message != "" || pod.Status.ContainerStatuses[0].Image != "" {
		t.Error("condition messages or status images were cached")
	}
}

func TestTrimPodKeepsWhatTheOperatorReads(t *testing.T) {
	out, err := trimPod(fatPod())
	if err != nil {
		t.Fatal(err)
	}
	pod := out.(*corev1.Pod)
	if pod.Name != "checkout-7d9f8b6c5-abcde" || pod.Namespace != "shop" || pod.UID != "uid-pod" ||
		pod.ResourceVersion != "42" || pod.Labels["app"] != "checkout" || pod.Spec.NodeName != "n1" {
		t.Errorf("identity, labels or node lost: %+v", pod.ObjectMeta)
	}
	if !isPodEligible(pod) || !podReady(pod) || pod.Status.PodIP != "10.0.0.7" {
		t.Error("phase, readiness or pod IP lost")
	}
	if agentPort(pod) != "9091" {
		t.Errorf("agentPort = %s, want the named inspect port", agentPort(pod))
	}
	if kind, name := podworkload.Of(pod); kind != "Deployment" || name != "checkout" {
		t.Errorf("workload = %s/%s, want Deployment/checkout", kind, name)
	}
	if pod.Spec.InitContainers[0].Name != reportUploaderContainerName ||
		pod.Status.InitContainerStatuses[0].RestartCount != 2 ||
		pod.Status.InitContainerStatuses[0].State.Terminated.Message != "s3://bucket/report" {
		t.Error("the report uploader's identity or termination message was lost")
	}
	if pod.Status.ContainerStatuses[0].State.Terminated.Message != `{"totalEvents":3}` {
		t.Error("the session summary termination message was lost")
	}
}

func TestTrimPodPassesOtherObjectsThroughAndKeepsNilLists(t *testing.T) {
	cm := &corev1.ConfigMap{}
	if out, err := trimPod(cm); err != nil || out != cm {
		t.Errorf("trimPod(ConfigMap) = %v, %v", out, err)
	}
	out, err := trimPod(&corev1.Pod{})
	if err != nil {
		t.Fatal(err)
	}
	pod := out.(*corev1.Pod)
	if pod.Spec.Containers != nil || pod.Status.ContainerStatuses != nil {
		t.Error("empty lists became non-nil")
	}
}
