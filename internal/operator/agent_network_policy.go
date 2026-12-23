package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

// AgentNetworkPolicyEnv carries the chart's networkPolicy values to the
// operator. The chart's own policies cover only its namespace; with these
// values the operator gives a fleet that TracerConfig.spec.systemNamespace
// places elsewhere the same policies.
const AgentNetworkPolicyEnv = "PODTRACE_AGENT_NETWORK_POLICY"

// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete

// AgentNetworkPolicy mirrors the chart's networkPolicy values. Enabled false
// still matters: the operator then removes the policies it made earlier.
type AgentNetworkPolicy struct {
	Enabled bool `json:"enabled"`
	// Cilium reports that the cluster serves cilium.io/v2, so the operator
	// may read and write CiliumNetworkPolicies.
	Cilium                  bool                             `json:"cilium"`
	OperatorNamespace       string                           `json:"operatorNamespace"`
	OperatorPodLabels       map[string]string                `json:"operatorPodLabels"`
	MetricsFrom             []networkingv1.NetworkPolicyPeer `json:"metricsFrom,omitempty"`
	InspectFrom             []networkingv1.NetworkPolicyPeer `json:"inspectFrom,omitempty"`
	AllowAPIServerToInspect bool                             `json:"allowAPIServerToInspect"`
	AllowAPIServerProxy     bool                             `json:"allowAPIServerProxy"`
	AllowRemoteNodes        bool                             `json:"allowRemoteNodes"`

	renderedElsewhere bool
}

// AgentNetworkPolicyFromEnv reads AgentNetworkPolicyEnv. Unset means the
// operator was deployed without the chart's values (OLM, an older chart)
// and leaves NetworkPolicies alone.
func AgentNetworkPolicyFromEnv() (*AgentNetworkPolicy, error) {
	raw, ok := os.LookupEnv(AgentNetworkPolicyEnv)
	if !ok || raw == "" {
		return nil, nil
	}
	p, err := parseAgentNetworkPolicy([]byte(raw))
	if err != nil {
		return nil, err
	}
	p.placeOperator(os.Getenv("POD_NAMESPACE"))
	return p, nil
}

// placeOperator points the policies' operator peer at the namespace the
// operator pod runs in, which the downward API reports, rather than the one
// the values name: under OLM the operator runs in the namespace OLM installs
// it to, whatever the CSV says. Without POD_NAMESPACE the values are kept.
func (p *AgentNetworkPolicy) placeOperator(podNamespace string) {
	if podNamespace == "" || podNamespace == p.OperatorNamespace {
		return
	}
	p.renderedElsewhere = true
	p.OperatorNamespace = podNamespace
}

func parseAgentNetworkPolicy(raw []byte) (*AgentNetworkPolicy, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p AgentNetworkPolicy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", AgentNetworkPolicyEnv, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: trailing data after the JSON object", AgentNetworkPolicyEnv)
	}
	if len(p.MetricsFrom) == 0 {
		p.MetricsFrom = nil
	}
	if len(p.InspectFrom) == 0 {
		p.InspectFrom = nil
	}
	if !p.Enabled {
		return &p, nil
	}
	if errs := validation.IsDNS1123Label(p.OperatorNamespace); len(errs) > 0 {
		return nil, fmt.Errorf("%s: operatorNamespace %q: %v", AgentNetworkPolicyEnv, p.OperatorNamespace, errs)
	}
	if len(p.OperatorPodLabels) == 0 {
		return nil, fmt.Errorf("%s: operatorPodLabels is empty, which would admit every pod in %s", AgentNetworkPolicyEnv, p.OperatorNamespace)
	}
	return &p, nil
}

var ciliumNetworkPolicyGVK = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}

func agentAPIServerInspectPolicyName(tracerConfigName string) string {
	return AgentDaemonSetName(tracerConfigName) + "-apiserver-inspect"
}

func agentAPIServerProxyPolicyName(tracerConfigName string) string {
	return AgentDaemonSetName(tracerConfigName) + "-apiserver-proxy"
}

// coveredByChart reports whether the chart's own policies already select the
// fleet: they live in the operator's namespace and match every agent there.
// An operator not installed by the chart has none.
func (p *AgentNetworkPolicy) coveredByChart(systemNS string) bool {
	return !p.renderedElsewhere && systemNS == p.OperatorNamespace
}

func (p *AgentNetworkPolicy) operatorPeer() networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
			"kubernetes.io/metadata.name": p.OperatorNamespace,
		}},
		PodSelector: &metav1.LabelSelector{MatchLabels: copyLabels(p.OperatorPodLabels)},
	}
}

func copyLabels(in map[string]string) map[string]string {
	return maps.Clone(in)
}

func agentFleetSelector(tracerConfigName string) map[string]string {
	return map[string]string{
		LabelManagedBy:    ManagedByValue,
		LabelComponent:    ComponentAgent,
		LabelTracerConfig: tracerConfigName,
	}
}

// AgentNetworkPolicySpec is the chart's agent NetworkPolicy for one
// fleet. The operator sits in another namespace, so its peer carries a
// namespaceSelector; the inspectFrom and metricsFrom peers apply as written,
// so a peer without one names pods in the fleet's namespace.
func (p *AgentNetworkPolicy) AgentNetworkPolicySpec(tracerConfigName string) networkingv1.NetworkPolicySpec {
	port := func(name string) []networkingv1.NetworkPolicyPort {
		named := intstr.FromString(name)
		tcp := corev1.ProtocolTCP
		return []networkingv1.NetworkPolicyPort{{Port: &named, Protocol: &tcp}}
	}
	operator := p.operatorPeer()
	inspectFrom := append([]networkingv1.NetworkPolicyPeer{operator}, p.InspectFrom...)
	return networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: agentFleetSelector(tracerConfigName)},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: port("health")},
			{Ports: port("metrics"), From: p.MetricsFrom},
			{Ports: port("metrics"), From: []networkingv1.NetworkPolicyPeer{operator}},
			{Ports: port(agentInspectPortName), From: inspectFrom},
		},
	}
}

func (p *AgentNetworkPolicy) apiServerEntities() []any {
	entities := []any{"kube-apiserver"}
	if p.AllowRemoteNodes {
		entities = append(entities, "remote-node")
	}
	return entities
}

func (p *AgentNetworkPolicy) ciliumPolicySpec(tracerConfigName, port string) map[string]any {
	selector := map[string]any{}
	for k, v := range agentFleetSelector(tracerConfigName) {
		selector[k] = v
	}
	return map[string]any{
		"endpointSelector": map[string]any{"matchLabels": selector},
		"ingress": []any{map[string]any{
			"fromEntities": p.apiServerEntities(),
			"toPorts": []any{map[string]any{
				"ports": []any{map[string]any{"port": port, "protocol": "TCP"}},
			}},
		}},
	}
}

// desiredCiliumPolicies maps each CiliumNetworkPolicy the fleet needs to its
// spec.
func (p *AgentNetworkPolicy) desiredCiliumPolicies(tracerConfigName string) map[string]map[string]any {
	out := map[string]map[string]any{}
	if p.AllowAPIServerToInspect {
		out[agentAPIServerInspectPolicyName(tracerConfigName)] = p.ciliumPolicySpec(tracerConfigName, fmt.Sprint(agentInspectPort))
	}
	if p.AllowAPIServerProxy {
		out[agentAPIServerProxyPolicyName(tracerConfigName)] = p.ciliumPolicySpec(tracerConfigName, agentMetricsPort)
	}
	return out
}

// ensureAgentNetworkPolicies gives a fleet outside the operator's namespace
// the policies the chart gives the fleet inside it, and removes the ones it
// made for this fleet anywhere else: in a namespace the fleet left, or
// everywhere once the chart's policy is off.
func (r *TracerConfigReconciler) ensureAgentNetworkPolicies(ctx context.Context, tc *podtracev1alpha1.TracerConfig, systemNS string) error {
	p := r.NetworkPolicy
	if p == nil {
		return nil
	}
	want := p.Enabled && !p.coveredByChart(systemNS)

	if want {
		np := &networkingv1.NetworkPolicy{
			ObjectMeta: ManagedObjectMeta(AgentDaemonSetName(tc.Name), systemNS, ComponentAgent, agentObjectLabels(tc.Name)),
		}
		_, err := controllerutil.CreateOrUpdate(ctx, r.writer(), np, func() error {
			if releasedByHelm(np) {
				return errReleasedByHelm
			}
			np.Labels = mergeLabels(np.Labels, agentObjectLabels(tc.Name))
			np.Spec = p.AgentNetworkPolicySpec(tc.Name)
			return controllerutil.SetControllerReference(tc, np, r.Scheme)
		})
		if errors.Is(err, errReleasedByHelm) {
			log.FromContext(ctx).Info("leaving the agent NetworkPolicy to the Helm release that owns it",
				"namespace", systemNS, "name", np.Name, "release", np.Annotations[helmReleaseNameAnnotation])
		} else if err != nil {
			return fmt.Errorf("ensure agent NetworkPolicy %s/%s: %w", systemNS, np.Name, err)
		}
	}
	if err := r.deleteAgentNetworkPoliciesExcept(ctx, tc.Name, systemNS, want); err != nil {
		return err
	}

	if !p.Cilium {
		return nil
	}
	desired := map[string]map[string]any{}
	if want {
		desired = p.desiredCiliumPolicies(tc.Name)
	}
	for name, spec := range desired {
		if err := r.applyCiliumPolicy(ctx, tc, systemNS, name, spec); err != nil {
			return err
		}
	}
	return r.deleteCiliumPoliciesExcept(ctx, tc.Name, systemNS, desired)
}

// helmReleaseNameAnnotation marks an object a Helm release owns. The
// operator never takes such an object over, so it can never delete one either.
const helmReleaseNameAnnotation = "meta.helm.sh/release-name"

var errReleasedByHelm = errors.New("object belongs to a Helm release")

func releasedByHelm(obj client.Object) bool {
	return obj.GetAnnotations()[helmReleaseNameAnnotation] != ""
}

func (r *TracerConfigReconciler) deleteAgentNetworkPoliciesExcept(ctx context.Context, tracerConfigName, keepNS string, keep bool) error {
	var list networkingv1.NetworkPolicyList
	if err := r.List(ctx, &list, client.MatchingLabels(agentObjectLabels(tracerConfigName))); err != nil {
		return fmt.Errorf("list agent NetworkPolicies: %w", err)
	}
	for i := range list.Items {
		np := &list.Items[i]
		if keep && np.Namespace == keepNS && np.Name == AgentDaemonSetName(tracerConfigName) {
			continue
		}
		if err := r.Delete(ctx, np); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete agent NetworkPolicy %s/%s: %w", np.Namespace, np.Name, err)
		}
	}
	return nil
}

func (r *TracerConfigReconciler) applyCiliumPolicy(ctx context.Context, tc *podtracev1alpha1.TracerConfig, namespace, name string, spec map[string]any) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(ciliumNetworkPolicyGVK)
	obj.SetNamespace(namespace)
	obj.SetName(name)
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, obj, func() error {
		if releasedByHelm(obj) {
			return errReleasedByHelm
		}
		obj.SetLabels(mergeLabels(obj.GetLabels(), ManagedObjectMeta(name, namespace, ComponentAgent, agentObjectLabels(tc.Name)).Labels))
		obj.Object["spec"] = spec
		return controllerutil.SetControllerReference(tc, obj, r.Scheme)
	})
	if errors.Is(err, errReleasedByHelm) {
		log.FromContext(ctx).Info("leaving the CiliumNetworkPolicy to the Helm release that owns it",
			"namespace", namespace, "name", name, "release", obj.GetAnnotations()[helmReleaseNameAnnotation])
		return nil
	}
	if err != nil {
		if meta.IsNoMatchError(err) {
			log.FromContext(ctx).Info("skipping CiliumNetworkPolicy: the cluster no longer serves cilium.io/v2",
				"namespace", namespace, "name", name)
			return nil
		}
		return fmt.Errorf("ensure CiliumNetworkPolicy %s/%s: %w", namespace, name, err)
	}
	return nil
}

func (r *TracerConfigReconciler) deleteCiliumPoliciesExcept(ctx context.Context, tracerConfigName, keepNS string, keep map[string]map[string]any) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(ciliumNetworkPolicyGVK.GroupVersion().WithKind(ciliumNetworkPolicyGVK.Kind + "List"))
	if err := r.List(ctx, list, client.MatchingLabels(agentObjectLabels(tracerConfigName))); err != nil {
		if meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("list agent CiliumNetworkPolicies: %w", err)
	}
	for i := range list.Items {
		obj := &list.Items[i]
		if _, wanted := keep[obj.GetName()]; wanted && obj.GetNamespace() == keepNS {
			continue
		}
		if err := r.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete CiliumNetworkPolicy %s/%s: %w", obj.GetNamespace(), obj.GetName(), err)
		}
	}
	return nil
}
