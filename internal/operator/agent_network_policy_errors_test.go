package operator

import (
	"context"
	"errors"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

var errInjected = errors.New("injected")

func isCilium(obj any) bool {
	switch o := obj.(type) {
	case *unstructured.Unstructured:
		return o.GroupVersionKind().Kind == ciliumNetworkPolicyGVK.Kind
	case *unstructured.UnstructuredList:
		return strings.HasPrefix(o.GroupVersionKind().Kind, ciliumNetworkPolicyGVK.Kind)
	}
	return false
}

func noCiliumMatch() error {
	return &apimeta.NoKindMatchError{GroupKind: ciliumNetworkPolicyGVK.GroupKind(), SearchedVersions: []string{"v2"}}
}

func interceptedPolicyReconciler(t *testing.T, policy *AgentNetworkPolicy, funcs interceptor.Funcs, objects ...client.Object) (*TracerConfigReconciler, client.Client) {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(policyTestMapper(t)).
		WithStatusSubresource(&podtracev1alpha1.TracerConfig{}).
		WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
	return &TracerConfigReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system", NetworkPolicy: policy}, c
}

func reconcileFleetErr(r *TracerConfigReconciler) error {
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "fleet-b"}})
	return err
}

func TestAPolicyFailureStopsTheFleetAndMarksItDegraded(t *testing.T) {
	r, c := interceptedPolicyReconciler(t, mustParsePolicy(t, chartPolicyJSON), interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
				return errInjected
			}
			return cl.Create(ctx, obj, opts...)
		},
	}, fleetIn("fleet-b"))
	if err := reconcileFleetErr(r); !errors.Is(err, errInjected) {
		t.Fatalf("reconcile error = %v, want the injected one", err)
	}
	var got podtracev1alpha1.TracerConfig
	if err := c.Get(context.Background(), types.NamespacedName{Name: "fleet-b"}, &got); err != nil {
		t.Fatal(err)
	}
	cond := findCondition(got.Status.Conditions, ConditionDegraded)
	if cond == nil || cond.Reason != "NetworkPolicyError" {
		t.Errorf("Degraded = %+v, want NetworkPolicyError", cond)
	}
	if ds := agentDaemonSets(t, c); ds != 0 {
		t.Errorf("%d agent DaemonSets created before the fleet's NetworkPolicy exists", ds)
	}
}

func TestPolicyAPIErrorsAreReported(t *testing.T) {
	withStale := append([]client.Object{fleetIn("fleet-b")}, staleFleetPolicies("fleet-old")...)
	for name, tt := range map[string]struct {
		funcs   interceptor.Funcs
		objects []client.Object
	}{
		"listing NetworkPolicies": {funcs: interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*networkingv1.NetworkPolicyList); ok {
					return errInjected
				}
				return cl.List(ctx, list, opts...)
			},
		}},
		"deleting a stale NetworkPolicy": {objects: withStale, funcs: interceptor.Funcs{
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
					return errInjected
				}
				return cl.Delete(ctx, obj, opts...)
			},
		}},
		"applying a CiliumNetworkPolicy": {funcs: interceptor.Funcs{
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if isCilium(obj) {
					return errInjected
				}
				return cl.Create(ctx, obj, opts...)
			},
		}},
		"listing CiliumNetworkPolicies": {funcs: interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if isCilium(list) {
					return errInjected
				}
				return cl.List(ctx, list, opts...)
			},
		}},
		"deleting a stale CiliumNetworkPolicy": {objects: withStale, funcs: interceptor.Funcs{
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if isCilium(obj) {
					return errInjected
				}
				return cl.Delete(ctx, obj, opts...)
			},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			objects := tt.objects
			if objects == nil {
				objects = []client.Object{fleetIn("fleet-b")}
			}
			r, _ := interceptedPolicyReconciler(t, mustParsePolicy(t, chartPolicyJSON), tt.funcs, objects...)
			if err := reconcileFleetErr(r); !errors.Is(err, errInjected) {
				t.Errorf("reconcile error = %v, want the injected one", err)
			}
		})
	}
}

func TestAClusterWithoutCiliumStillGetsItsFleet(t *testing.T) {
	r, c := interceptedPolicyReconciler(t, mustParsePolicy(t, chartPolicyJSON), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if isCilium(obj) {
				return noCiliumMatch()
			}
			return cl.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if isCilium(list) {
				return noCiliumMatch()
			}
			return cl.List(ctx, list, opts...)
		},
	}, fleetIn("fleet-b"))
	if err := reconcileFleetErr(r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(agentPolicies(t, c)) != 1 {
		t.Error("the NetworkPolicy must still be applied")
	}
	if agentDaemonSets(t, c) != 1 {
		t.Error("a cluster that dropped Cilium must still get its agents")
	}
}

func TestWithAgentNetworkPolicy(t *testing.T) {
	set := &AgentNetworkPolicy{Enabled: true}
	opts := DefaultOptions()
	opts.AgentNetworkPolicy = set
	t.Setenv(AgentNetworkPolicyEnv, "{")
	got, err := withAgentNetworkPolicy(opts)
	if err != nil || got.AgentNetworkPolicy != set {
		t.Errorf("a caller's policy must win over the env: %+v, %v", got.AgentNetworkPolicy, err)
	}

	t.Setenv(AgentNetworkPolicyEnv, chartPolicyJSON)
	got, err = withAgentNetworkPolicy(DefaultOptions())
	if err != nil || got.AgentNetworkPolicy == nil || got.AgentNetworkPolicy.OperatorNamespace != "podtrace-system" {
		t.Errorf("env policy = %+v, %v", got.AgentNetworkPolicy, err)
	}
}

func TestRunRefusesAMalformedAgentNetworkPolicy(t *testing.T) {
	t.Setenv(AgentNetworkPolicyEnv, "{")
	err := Run(context.Background(), DefaultOptions())
	if err == nil || !strings.Contains(err.Error(), AgentNetworkPolicyEnv) {
		t.Errorf("Run = %v, want an error naming %s", err, AgentNetworkPolicyEnv)
	}
}

func agentDaemonSets(t *testing.T, c client.Client) int {
	t.Helper()
	var list appsv1.DaemonSetList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return len(list.Items)
}

func TestWithoutCiliumTheOperatorNeverTouchesCiliumPolicies(t *testing.T) {
	p := mustParsePolicy(t, chartPolicyJSON)
	p.Cilium = false
	r, c := interceptedPolicyReconciler(t, p, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if isCilium(list) {
				t.Error("listed CiliumNetworkPolicies without RBAC for them")
			}
			return cl.List(ctx, list, opts...)
		},
	}, fleetIn("fleet-b"))
	if err := reconcileFleetErr(r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(agentPolicies(t, c)) != 1 {
		t.Error("the NetworkPolicy must still be applied")
	}
}

func TestAPolicyErrorIsReturnedEvenWhenTheStatusWriteFails(t *testing.T) {
	r, _ := interceptedPolicyReconciler(t, mustParsePolicy(t, chartPolicyJSON), interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
				return errInjected
			}
			return cl.Create(ctx, obj, opts...)
		},
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return errors.New("status write failed")
		},
	}, fleetIn("fleet-b"))
	if err := reconcileFleetErr(r); !errors.Is(err, errInjected) {
		t.Errorf("reconcile error = %v, want the NetworkPolicy error", err)
	}
}
