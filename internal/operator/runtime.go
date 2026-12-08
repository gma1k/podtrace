package operator

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
	"github.com/gma1k/podtrace/internal/alerting"
	webhookv1alpha1 "github.com/gma1k/podtrace/internal/webhook/v1alpha1"
)

type Options struct {
	SystemNamespace string

	MetricsBindAddress string

	HealthBindAddress string

	LeaderElection          bool
	LeaderElectionNamespace string
	LeaderElectionID        string

	WebhookPort    int
	WebhookCertDir string

	WebhookCertificates *WebhookCertificateOptions

	SyncPeriod time.Duration

	GracefulShutdownTimeout time.Duration

	BootstrapFallbackImage string

	BootstrapTracerConfigName string

	CorrelationInterval time.Duration

	AgentNetworkPolicy *AgentNetworkPolicy
}

func DefaultOptions() Options {
	return Options{
		SystemNamespace:         "podtrace-system",
		MetricsBindAddress:      ":8080",
		HealthBindAddress:       ":8081",
		LeaderElection:          true,
		LeaderElectionNamespace: "podtrace-system",
		LeaderElectionID:        "podtrace-operator.podtrace.io",
		WebhookPort:             9443,
		WebhookCertDir:          "/var/run/podtrace/tls",
	}
}

// NewScheme returns a scheme with both client-go's default types and
// the podtrace v1alpha1 API group registered.
func NewScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, fmt.Errorf("clientgo scheme: %w", err)
	}
	if err := podtracev1alpha1.AddToScheme(s); err != nil {
		return nil, fmt.Errorf("podtrace scheme: %w", err)
	}
	return s, nil
}

func Run(ctx context.Context, opts Options) error {
	if opts.SystemNamespace == "" {
		return errors.New("operator: SystemNamespace is required")
	}

	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))

	opts, err := withAgentNetworkPolicy(opts)
	if err != nil {
		return err
	}

	scheme, err := NewScheme()
	if err != nil {
		return err
	}

	correlator := &IssueCorrelator{
		SystemNamespace: opts.SystemNamespace,
		Interval:        opts.CorrelationInterval,
		Logger:          ctrl.Log.WithName("issue-correlator"),
	}
	if err := correlator.Register(ctrlmetrics.Registry); err != nil {
		return fmt.Errorf("register issue correlation metrics: %w", err)
	}

	managerOpts := managerOptions(opts, scheme, correlator.Handler())

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), managerOpts)
	if err != nil {
		return fmt.Errorf("build manager: %w", err)
	}

	if err := registerReconcilers(mgr, opts); err != nil {
		return fmt.Errorf("register reconcilers: %w", err)
	}

	correlator.Client = mgr.GetClient()
	correlator.Writer = mgr.GetClient()
	if err := mgr.Add(correlator); err != nil {
		return fmt.Errorf("register issue correlation: %w", err)
	}

	if opts.WebhookCertDir != "" {
		if err := registerWebhooks(mgr, opts.SystemNamespace); err != nil {
			return fmt.Errorf("register webhooks: %w", err)
		}
		if err := provisionWebhookCertificates(ctx, mgr, opts); err != nil {
			return err
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("add healthz: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("add readyz: %w", err)
	}

	if err := mgr.Add(&BootstrapDefaultTracerConfig{
		Client:           mgr.GetClient(),
		SystemNamespace:  opts.SystemNamespace,
		FallbackImage:    opts.BootstrapFallbackImage,
		TracerConfigName: opts.BootstrapTracerConfigName,
	}); err != nil {
		return fmt.Errorf("register TracerConfig bootstrap: %w", err)
	}

	if err := mgr.Add(&SessionChildReaper{Client: mgr.GetClient()}); err != nil {
		return fmt.Errorf("register session-child reaper: %w", err)
	}

	startCacheSyncWatchdog(ctx, mgr)

	return mgr.Start(ctx)
}

// withAgentNetworkPolicy fills opts.AgentNetworkPolicy from
// AgentNetworkPolicyEnv unless the caller set it.
func withAgentNetworkPolicy(opts Options) (Options, error) {
	if opts.AgentNetworkPolicy != nil {
		return opts, nil
	}
	policy, err := AgentNetworkPolicyFromEnv()
	if err != nil {
		return opts, err
	}
	opts.AgentNetworkPolicy = policy
	return opts, nil
}

// managerOptions assembles the controller manager's options: metrics and
// health endpoints, leader election, the webhook server, and the cache
// shape (trimmed or filtered informers, and kinds read uncached).
func managerOptions(opts Options, scheme *runtime.Scheme, correlations http.Handler) ctrl.Options {
	managerOpts := ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress:   opts.MetricsBindAddress,
			ExtraHandlers: map[string]http.Handler{CorrelationsPath: correlations},
		},
		HealthProbeBindAddress:  opts.HealthBindAddress,
		LeaderElection:          opts.LeaderElection,
		LeaderElectionID:        leaderElectionID(opts),
		LeaderElectionNamespace: opts.LeaderElectionNamespace,
		Controller:              config.Controller{CacheSyncTimeout: cacheSyncWait},
	}
	if opts.GracefulShutdownTimeout > 0 {
		managerOpts.GracefulShutdownTimeout = &opts.GracefulShutdownTimeout
	}
	if opts.WebhookCertDir != "" {
		managerOpts.WebhookServer = webhook.NewServer(webhook.Options{
			Port:    opts.WebhookPort,
			CertDir: opts.WebhookCertDir,
		})
	}
	managerOpts.Cache.ByObject = map[client.Object]cache.ByObject{
		&corev1.Node{}:   {Transform: stripNodeStatus},
		&corev1.Secret{}: {Transform: stripSecretData},
		&corev1.Event{}:  {Field: alertEventFieldSelector(), Transform: stripAlertEvent},

		&discoveryv1.EndpointSlice{}: {Transform: trimEndpointSlice},

		&networkingv1.NetworkPolicy{}: {Label: managedByOperatorSelector()},
	}
	managerOpts.Client = uncachedClientOptions()
	if opts.SyncPeriod > 0 {
		managerOpts.Cache.SyncPeriod = &opts.SyncPeriod
	}
	return managerOpts
}

// uncachedClientOptions sends ConfigMap reads straight to the API server. No
// controller watches ConfigMaps, and a cache of them would hold every
// ConfigMap in the cluster with its data, so a tenant could exhaust the
// operator's memory by creating large ones in its own namespace.
func uncachedClientOptions() client.Options {
	return client.Options{
		Cache: &client.CacheOptions{
			DisableFor: []client.Object{&corev1.ConfigMap{}},
		},
	}
}

// managedByOperatorSelector limits the NetworkPolicy cache to the ones the
// operator made, rather than every policy in the cluster.
func managedByOperatorSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{LabelManagedBy: ManagedByValue})
}

func alertEventFieldSelector() fields.Selector {
	return fields.OneTermEqualSelector("reason", alerting.EventReasonAlert)
}

// stripSecretData keeps what the operator reads of a cached Secret: its
// identity, labels and type.
func stripSecretData(obj any) (any, error) {
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return obj, nil
	}
	secret.Data = nil
	secret.StringData = nil
	secret.Annotations = nil
	secret.ManagedFields = nil
	return secret, nil
}

const maxAlertAnnotationBytes = 128

// alertEventAnnotations are the annotations parseAlertEvent reads.
var alertEventAnnotations = []string{
	alerting.AnnotationAlertSource,
	alerting.AnnotationAlertSeverity,
	alerting.AnnotationIssueID,
}

// stripAlertEvent keeps only what parseAlertEvent and the trigger mapping
// read of a cached Event, with the message already cut to the length a
// session takes.
func stripAlertEvent(obj any) (any, error) {
	ev, ok := obj.(*corev1.Event)
	if !ok {
		return obj, nil
	}
	var annotations map[string]string
	for _, key := range alertEventAnnotations {
		value, ok := ev.Annotations[key]
		if !ok || len(value) > maxAlertAnnotationBytes {
			continue
		}
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[key] = value
	}
	return &corev1.Event{
		TypeMeta: ev.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Name:              ev.Name,
			Namespace:         ev.Namespace,
			UID:               ev.UID,
			ResourceVersion:   ev.ResourceVersion,
			CreationTimestamp: ev.CreationTimestamp,
			DeletionTimestamp: ev.DeletionTimestamp,
			Annotations:       annotations,
		},
		InvolvedObject: corev1.ObjectReference{
			Kind:      ev.InvolvedObject.Kind,
			Namespace: ev.InvolvedObject.Namespace,
			Name:      ev.InvolvedObject.Name,
			UID:       ev.InvolvedObject.UID,
		},
		Reason:              ev.Reason,
		Message:             truncateReason(ev.Message),
		Source:              corev1.EventSource{Component: ev.Source.Component},
		ReportingController: ev.ReportingController,
		FirstTimestamp:      ev.FirstTimestamp,
		LastTimestamp:       ev.LastTimestamp,
		EventTime:           ev.EventTime,
		Count:               ev.Count,
		Type:                ev.Type,
	}, nil
}

// stripNodeStatus drops the bulk of a cached Node.
func stripNodeStatus(obj any) (any, error) {
	node, ok := obj.(*corev1.Node)
	if !ok {
		return obj, nil
	}
	node.Status = corev1.NodeStatus{}
	node.ManagedFields = nil
	return node, nil
}

func leaderElectionID(opts Options) string {
	if opts.LeaderElectionID != "" {
		return opts.LeaderElectionID
	}
	return "podtrace-operator.podtrace.io"
}

// registerWebhooks wires the validating webhooks onto the manager.
func registerWebhooks(mgr ctrl.Manager, systemNamespace string) error {
	if err := webhookv1alpha1.SetupPodTraceWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("podtrace webhook: %w", err)
	}
	if err := webhookv1alpha1.SetupPodTraceSessionWebhookWithManager(mgr, systemNamespace); err != nil {
		return fmt.Errorf("podtracesession webhook: %w", err)
	}
	if err := webhookv1alpha1.SetupExporterConfigWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("exporterconfig webhook: %w", err)
	}
	if err := webhookv1alpha1.SetupPodTraceScheduleWebhookWithManager(mgr, systemNamespace); err != nil {
		return fmt.Errorf("podtraceschedule webhook: %w", err)
	}
	if err := webhookv1alpha1.SetupTracerConfigWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("tracerconfig webhook: %w", err)
	}
	if err := webhookv1alpha1.SetupApplicationTraceWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("applicationtrace webhook: %w", err)
	}
	return nil
}
