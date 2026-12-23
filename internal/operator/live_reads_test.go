package operator

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

func TestWithLiveReadsUpdatesAnObjectTheCacheDoesNotHold(t *testing.T) {
	scheme := newOperatorScheme(t)
	existing := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "podtrace-system"}}
	live := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()
	cached := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
			return apierrors.NewNotFound(corev1.Resource("serviceaccounts"), key.Name)
		},
		Create: func(ctx context.Context, _ client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return live.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, _ client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			return live.Update(ctx, obj, opts...)
		},
	}).Build()

	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "podtrace-system"}}
	mutate := func() error {
		sa.Labels = mergeLabels(sa.Labels, map[string]string{LabelManagedBy: ManagedByValue})
		return nil
	}
	if _, err := controllerutil.CreateOrUpdate(context.Background(), cached, sa, mutate); !apierrors.IsAlreadyExists(err) {
		t.Fatalf("through the cache alone: %v, want AlreadyExists", err)
	}
	op, err := controllerutil.CreateOrUpdate(context.Background(), withLiveReads(cached, live), sa, mutate)
	if err != nil || op != controllerutil.OperationResultUpdated {
		t.Fatalf("with live reads: %v %v, want the existing object updated", op, err)
	}
	var got corev1.ServiceAccount
	if err := live.Get(context.Background(), client.ObjectKeyFromObject(sa), &got); err != nil {
		t.Fatal(err)
	}
	if got.Labels[LabelManagedBy] != ManagedByValue {
		t.Errorf("labels = %v, want the operator's label", got.Labels)
	}
}

func TestWithLiveReadsPassesCacheErrorsThrough(t *testing.T) {
	scheme := newOperatorScheme(t)
	cached := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return errInternal()
		},
	}).Build()
	live := fake.NewClientBuilder().WithScheme(scheme).Build()
	var sa corev1.ServiceAccount
	if err := withLiveReads(cached, live).Get(context.Background(), client.ObjectKey{Name: "x"}, &sa); !apierrors.IsInternalError(err) {
		t.Errorf("Get = %v, want the cache's error", err)
	}
}

func TestWithLiveReadsWithoutAReaderIsTheClient(t *testing.T) {
	c := fake.NewClientBuilder().Build()
	if got := withLiveReads(c, nil); got != c {
		t.Errorf("withLiveReads(c, nil) = %T, want c", got)
	}
}
