package operator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestAStatusWriteFailureEndsTheReconcileByItsCause(t *testing.T) {
	resource := schema.GroupResource{Group: "podtrace.io", Resource: "podtraces"}
	other := errors.New("apiserver down")
	for name, tc := range map[string]struct {
		err     error
		requeue time.Duration
		fails   bool
	}{
		"conflict": {apierrors.NewConflict(resource, "x", other), time.Second, false},
		"deleted":  {apierrors.NewNotFound(resource, "x"), 0, false},
		"other":    {other, 0, true},
	} {
		result, err := statusWriteFailed("update", tc.err)
		if result.RequeueAfter != tc.requeue || (err != nil) != tc.fails || (tc.fails && !errors.Is(err, other)) {
			t.Errorf("%s: result = %+v, err = %v", name, result, err)
		}
	}
}

func TestATracerConfigDeletedDuringItsReconcileIsNoError(t *testing.T) {
	t.Setenv("PODTRACE_ALLOWED_AGENT_IMAGE_REPOS", "ghcr.io/gma1k/podtrace")
	for name, config := range map[string]*podtracev1alpha1.TracerConfig{
		"reconciled":    fleetConfig("pool", podtracev1alpha1.TracerConfigSpec{Image: "ghcr.io/gma1k/podtrace:0.15.0"}),
		"refused":       fleetConfig("pool", podtracev1alpha1.TracerConfigSpec{Image: "evil.example.com/x:latest"}),
		"name too long": fleetConfig(strings.Repeat("a", podtracev1alpha1.MaxTracerConfigNameLength+1), podtracev1alpha1.TracerConfigSpec{}),
	} {
		t.Run(name, func(t *testing.T) {
			scheme := newOperatorScheme(t)
			writes := 0
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config).WithStatusSubresource(config).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourceUpdate: func(_ context.Context, _ client.Client, _ string, obj client.Object, _ ...client.SubResourceUpdateOption) error {
						writes++
						return apierrors.NewNotFound(schema.GroupResource{Group: "podtrace.io", Resource: "tracerconfigs"}, obj.GetName())
					},
				}).Build()
			r := &TracerConfigReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system"}
			result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: config.Name}})
			if err != nil || result.RequeueAfter != 0 || writes != 1 {
				t.Errorf("result = %+v, err = %v after %d status writes, want a quiet end", result, err, writes)
			}
		})
	}
}
