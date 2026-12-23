package operator

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type uncopyableConfigMap struct {
	corev1.ConfigMap
}

func (*uncopyableConfigMap) DeepCopyObject() runtime.Object {
	return &corev1.ConfigMapList{}
}

func TestPatchFinalizerRefusesAnObjectItCannotCopy(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).Build()
	changed, err := patchFinalizer(context.Background(), c, &uncopyableConfigMap{}, true)
	if changed || err == nil || !strings.Contains(err.Error(), "copy") {
		t.Fatalf("changed %v, err %v; want a copy error", changed, err)
	}
}

func TestPatchFinalizerSkipsTheWriteWhenNothingChanges(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).Build()
	cm := &corev1.ConfigMap{}
	if changed, err := patchFinalizer(context.Background(), c, cm, false); changed || err != nil {
		t.Fatalf("removing an absent finalizer: changed %v, err %v", changed, err)
	}
}
