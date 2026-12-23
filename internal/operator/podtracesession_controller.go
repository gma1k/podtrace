package operator

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
	"github.com/gma1k/podtrace/internal/config"
)

// PodTraceSessionReconciler turns a PodTraceSession CR into one Job per
// node hosting at least one matched pod.
type PodTraceSessionReconciler struct {
	client.Client
	APIReader       client.Reader
	Scheme          *runtime.Scheme
	SystemNamespace string

	nowFn func() time.Time
}

func (r *PodTraceSessionReconciler) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

const pendingMatchDeadline = 30 * time.Minute

// sessionPendingDeadline is the instant after which a zero-match session is
// failed terminally, or the zero time when the creation timestamp is unset.
func sessionPendingDeadline(s *podtracev1alpha1.PodTraceSession) time.Time {
	created := s.CreationTimestamp.Time
	if created.IsZero() {
		return time.Time{}
	}
	return created.Add(pendingMatchDeadline)
}

// +kubebuilder:rbac:groups=podtrace.io,resources=podtracesessions,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=podtrace.io,resources=podtracesessions/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=podtrace.io,resources=podtracesessions/finalizers,verbs=update
// +kubebuilder:rbac:groups=podtrace.io,resources=tracerconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=podtrace.io,resources=exporterconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups=core,resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete

// Reconcile fans a PodTraceSession out into per-node Jobs, then rolls
// Job status back into PodTraceSession.status.
func (r *PodTraceSessionReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// writer is the client the session's Jobs and RBAC are created and updated
// through.
func (r *PodTraceSessionReconciler) writer() client.Client {
	return withLiveReads(r.Client, r.APIReader)
}

func (r *PodTraceSessionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("podtracesession", req.String())

	var session podtracev1alpha1.PodTraceSession
	if err := r.Get(ctx, req.NamespacedName, &session); err != nil {
		if apierrors.IsNotFound(err) {
			forgetReportObservations(req.Namespace, req.Name)
			if n, err := reapChildrenOfDeletedSession(ctx, r.Client, r.reader(), req.NamespacedName); err != nil {
				return ctrl.Result{}, fmt.Errorf("remove what the deleted session left behind: %w", err)
			} else if n > 0 {
				logger.Info("removed children of a session deleted without its cleanup", "count", n)
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("get PodTraceSession: %w", err)
	}

	if !session.DeletionTimestamp.IsZero() {
		tc, err := r.resolveTracerConfig(ctx)
		if err != nil {
			logger.Info("TracerConfig unreadable during session deletion; using fallback system namespace for cleanup", "error", err.Error())
			tc = nil
		}
		sessionNS := systemNamespaceForSession(tc, r.SystemNamespace)
		namespaces, err := sessionChildNamespaces(ctx, r.Client, &session, candidateSystemNamespaces(sessionNS, r.SystemNamespace))
		if err != nil {
			return ctrl.Result{}, err
		}
		for _, ns := range namespaces {
			if err := cleanupPodTraceSessionChildren(ctx, r.Client, &session, ns); err != nil {
				return ctrl.Result{}, err
			}
		}
		forgetReportObservations(session.Namespace, session.Name)
		if _, err := patchFinalizer(ctx, r.Client, &session, false); err != nil {
			if res, handled := finalizerUpdateOutcome(err); handled {
				return res, nil
			}
			return ctrl.Result{}, fmt.Errorf("clear finalizer: %w", err)
		}
		return ctrl.Result{}, nil
	}
	if added, err := patchFinalizer(ctx, r.Client, &session, true); err != nil {
		if res, handled := finalizerUpdateOutcome(err); handled {
			return res, nil
		}
		return ctrl.Result{}, fmt.Errorf("set finalizer: %w", err)
	} else if added {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	if session.Status.State == podtracev1alpha1.SessionStateCompleted ||
		session.Status.State == podtracev1alpha1.SessionStateFailed {
		return r.reconcileTerminalSession(ctx, &session)
	}

	if err := validateManagedCRName("PodTraceSession", session.Name); err != nil {
		return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "NameTooLong", err.Error())
	}
	if session.Spec.Duration.Duration <= 0 {
		return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "InvalidDuration",
			fmt.Sprintf("spec.duration must be greater than zero, got %s", session.Spec.Duration.Duration))
	}

	if !podtracev1alpha1.SelectorHasTerms(session.Spec.Selector) && len(session.Spec.PodRefs) == 0 {
		return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "NoTargets", noTargetsMessage)
	}

	if session.Spec.ReportRef != nil && session.Spec.ReportRef.ObjectStore != nil {
		if err := podtracev1alpha1.ValidateObjectStoreReference(session.Spec.ReportRef.ObjectStore); err != nil {
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "ObjectStoreURIInvalid", err.Error())
		}
	}

	targets, err := r.resolveSessionTargets(ctx, &session)
	if err != nil {
		if strings.Contains(err.Error(), "invalid NamespaceSelector") {
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "NamespaceSelectorInvalid", err.Error())
		}
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ResolveTargets", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{}, err
	}
	session.Status.TargetNamespaces = targets.Namespaces
	if nodes := fannedOutNodes(session.Status.Jobs); len(nodes) > 0 {
		targets.Nodes = nodes
	}
	if len(targets.Nodes) == 0 {
		reason, message := "NoMatchedPods", "selector matched zero pods"
		switch {
		case len(targets.DeniedNamespaces) > 0:
			reason = "CrossNamespaceNotGranted"
			message = crossNamespaceDeniedMessage(session.Namespace, targets.DeniedNamespaces, sessionNamedNamespaces(&session))
		case len(targets.InvalidPodRefs) > 0:
			reason = "InvalidPodRefs"
			message = invalidPodRefsMessage(targets.InvalidPodRefs)
		}
		if deadline := sessionPendingDeadline(&session); !deadline.IsZero() && r.now().After(deadline) {
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, reason+"DeadlineExceeded",
				fmt.Sprintf("%s; no pods matched within %s of creation", message, pendingMatchDeadline))
		}
		logger.Info("no matched pods; session stays Pending until pods appear", "reason", reason)
		session.Status.State = podtracev1alpha1.SessionStatePending
		r.setCondition(&session, ConditionReconciled, metav1.ConditionTrue, reason, message)
		return ctrl.Result{RequeueAfter: 10 * time.Second}, r.Status().Update(ctx, &session)
	}

	resolved, err := r.resolveSessionTracerConfigs(ctx, &session, targets.Nodes)
	if err != nil {
		var missing *errNoTracerConfig
		if errors.As(err, &missing) {
			if missing.withdrawsSession() {
				if _, err := r.stopRunningSessionJobs(ctx, &session); err != nil {
					return ctrl.Result{}, err
				}
			}
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "TracerConfigUnresolved", err.Error())
		}
		return ctrl.Result{}, err
	}
	tc := resolved.primary()
	jobNamespaces, err := r.sessionJobNamespaces(ctx, resolved.namespaces)
	if err != nil {
		return ctrl.Result{}, err
	}
	revoked, err := r.stopRevokedJobs(ctx, &session, jobNamespaces)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(revoked) > 0 {
		if err := pruneSessionPodReadRBAC(ctx, r.Client, &session, sessionPodNamespaces(&session, targets)); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "CrossNamespaceGrantRevoked",
			fmt.Sprintf("namespace(s) %v no longer grant %q through the %s annotation; stopped the session Jobs that traced them",
				revoked, session.Namespace, podtracev1alpha1.AllowTracingFromAnnotation))
	}
	for _, node := range targets.Nodes {
		if d := effectiveSessionDuration(&session, resolved.forNode(node)); d > config.MaxDiagnoseDuration {
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "DurationTooLong",
				fmt.Sprintf("spec.duration %s on node %s exceeds the %s a session Job can run; lower spec.duration or set TracerConfig.spec.session.maxDuration",
					d, node, config.MaxDiagnoseDuration))
		}
	}

	var ec podtracev1alpha1.ExporterConfig
	hasExporter := session.Spec.ExporterRef.Name != ""
	ecKey := types.NamespacedName{Namespace: session.Namespace, Name: session.Spec.ExporterRef.Name}
	if err := r.Get(ctx, ecKey, &ec); hasExporter && err != nil {
		if apierrors.IsNotFound(err) {
			r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ExporterNotFound",
				fmt.Sprintf("ExporterConfig %s not found", ecKey))
			_ = r.Status().Update(ctx, &session)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		return ctrl.Result{}, fmt.Errorf("get ExporterConfig: %w", err)
	}
	if err := validateManagedCRName("ExporterConfig", ec.Name); err != nil {
		return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "ExporterConfigNameTooLong", err.Error())
	}
	refreshBundle := hasExporter
	var exporterInvalid string
	if hasExporter {
		if err := podtracev1alpha1.ValidateExporterConfigVariant(ec.Spec); err != nil {
			exporterInvalid = fmt.Sprintf("ExporterConfig %s is invalid: %v", ecKey, err)
			if len(session.Status.Jobs) == 0 {
				r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ExporterInvalid", exporterInvalid)
				_ = r.Status().Update(ctx, &session)
				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
			refreshBundle = false
		}
	}
	if err := checkSessionObjectStorePolicy(ctx, r.reader(), &session, objectStoreCredentialPolicy(&session, r.SystemNamespace)); err != nil {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ObjectStoreCreds", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{RequeueAfter: 60 * time.Second}, nil
	}
	if res, held, err := r.holdForCapacity(ctx, &session, tc, targets.Nodes); held || err != nil {
		return res, err
	}
	for _, ns := range resolved.namespaces {
		if err := ensureSessionExporterBundleIfReferenced(ctx, r.Client, r.reader(), &session, &ec, ns, refreshBundle); err != nil {
			r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "BundleSync", err.Error())
			_ = r.Status().Update(ctx, &session)
			return ctrl.Result{RequeueAfter: 60 * time.Second}, nil
		}

		if _, err := ensureSessionObjectStoreCredentials(ctx, r.Client, r.reader(), &session, ns); err != nil {
			r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ObjectStoreCreds", err.Error())
			_ = r.Status().Update(ctx, &session)
			return ctrl.Result{RequeueAfter: 60 * time.Second}, nil
		}

		if err := ensureSessionServiceAccount(ctx, r.writer(), &session, ns); err != nil {
			r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "SessionSA", err.Error())
			_ = r.Status().Update(ctx, &session)
			return ctrl.Result{}, err
		}
	}
	if reportSinkIsSecret(&session) {
		if err := checkSecretReportTarget(ctx, r.Client, &session); err != nil {
			var conflict *reportObjectConflictError
			if errors.As(err, &conflict) {
				return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "ReportObjectConflict", err.Error())
			}
			return ctrl.Result{}, err
		}
		nodesByNamespace := map[string][]string{}
		for _, node := range targets.Nodes {
			ns := resolved.namespaceForNode(node, r.SystemNamespace)
			nodesByNamespace[ns] = append(nodesByNamespace[ns], node)
		}
		if err := ensureSessionReportStaging(ctx, r.writer(), &session, nodesByNamespace); err != nil {
			r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "SessionRBAC", err.Error())
			_ = r.Status().Update(ctx, &session)
			return ctrl.Result{}, err
		}
	}
	if err := ensureSessionReportObject(ctx, r.Client, &session); err != nil {
		var conflict *reportObjectConflictError
		if errors.As(err, &conflict) {
			return ctrl.Result{}, r.failSessionTerminally(ctx, &session, "ReportObjectConflict", err.Error())
		}
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "SessionRBAC", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{}, err
	}
	if err := ensureSessionReportRBAC(ctx, r.writer(), &session, r.Scheme, resolved.namespaces); err != nil {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "SessionRBAC", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{}, err
	}
	if err := ensureSessionPodReadRBAC(ctx, r.writer(), &session, r.Scheme, sessionPodNamespaces(&session, targets), resolved.namespaces); err != nil {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "SessionRBAC", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{}, err
	}

	completedNodes := completedSessionNodes(session.Status.Jobs)
	jobs, err := r.ensureJobs(ctx, &session, resolved, targets, completedNodes)
	if err != nil {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "EnsureJobs", err.Error())
		_ = r.Status().Update(ctx, &session)
		return ctrl.Result{}, err
	}

	session.Status.Jobs = mergeSessionJobRefs(jobs, session.Status.Jobs)
	session.Status.State = computeSessionState(session.Status.Jobs, jobs, len(targets.Nodes))
	session.Status.ObservedGeneration = session.Generation

	summaryByNode, err := collectSessionSummaries(ctx, r.Client, jobs)
	if err != nil {
		return ctrl.Result{}, err
	}
	applySessionSummaries(&session, summaryByNode)
	if session.Status.StartTime == nil && anyJobStarted(jobs) {
		now := metav1.Now()
		session.Status.StartTime = &now
	}
	if isTerminal(session.Status.State) && session.Status.CompletionTime == nil {
		now := metav1.Now()
		session.Status.CompletionTime = &now
	}
	if isTerminal(session.Status.State) {
		r.publishSecretReport(ctx, &session)
	}
	reconciledMessage := fmt.Sprintf("%d Job(s) on %d node(s)", len(jobs), len(targets.Nodes))
	if len(targets.DeniedNamespaces) > 0 {
		reconciledMessage += "; " + crossNamespaceDeniedMessage(session.Namespace, targets.DeniedNamespaces, sessionNamedNamespaces(&session))
	}
	if len(targets.InvalidPodRefs) > 0 {
		reconciledMessage += "; " + invalidPodRefsMessage(targets.InvalidPodRefs)
	}
	r.setCondition(&session, ConditionReconciled, metav1.ConditionTrue, "Reconciled", reconciledMessage)
	if exporterInvalid != "" {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionTrue, "ExporterInvalid",
			exporterInvalid+"; the running session keeps its last valid exporter bundle")
	} else {
		r.setCondition(&session, ConditionDegraded, metav1.ConditionFalse, "Reconciled", "")
	}
	applySessionExportConditions(&session, summaryByNode)

	if obs, err := harvestReportLocation(ctx, r.Client, &session, resolved.namespaces); err != nil {
		logger.Error(err, "harvest report location")
	} else {
		applyReportUploadStatus(&session, obs)
		observeReportUploadMetrics(&session, obs)
	}

	if err := r.Status().Update(ctx, &session); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, fmt.Errorf("update status: %w", err)
	}

	if !isTerminal(session.Status.State) {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

func (r *PodTraceSessionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("podtracesession").
		For(&podtracev1alpha1.PodTraceSession{}).
		Watches(
			&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(r.namespaceToPodTraceSessions),
		).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(r.secretToPodTraceSessions),
		).
		Watches(
			&batchv1.Job{},
			handler.EnqueueRequestsFromMapFunc(r.heldSessionsForFreedSlot),
			builder.WithPredicates(sessionSlotFreedPredicate()),
		).
		WithOptions(defaultControllerOptions()).
		Complete(r)
}

// secretToPodTraceSessions maps a Secret event to the non-terminal
// PodTraceSessions whose ExporterConfig references that Secret.
func (r *PodTraceSessionReconciler) secretToPodTraceSessions(ctx context.Context, obj client.Object) []reconcile.Request {
	ecs := exporterConfigsReferencingSecret(ctx, r.Client, obj)
	if len(ecs) == 0 {
		return nil
	}
	referenced := make(map[string]struct{}, len(ecs))
	for i := range ecs {
		referenced[ecs[i].Name] = struct{}{}
	}
	var list podtracev1alpha1.PodTraceSessionList
	if err := r.List(ctx, &list, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		s := &list.Items[i]
		if s.Status.State == podtracev1alpha1.SessionStateCompleted ||
			s.Status.State == podtracev1alpha1.SessionStateFailed {
			continue
		}
		if _, ok := referenced[s.Spec.ExporterRef.Name]; ok {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: client.ObjectKey{Namespace: s.Namespace, Name: s.Name},
			})
		}
	}
	return reqs
}

// namespaceToPodTraceSessions returns the set of PodTraceSessions
// that should re-reconcile when any Namespace event fires.
func (r *PodTraceSessionReconciler) namespaceToPodTraceSessions(ctx context.Context, _ client.Object) []reconcile.Request {
	var list podtracev1alpha1.PodTraceSessionList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		s := &list.Items[i]
		if s.Spec.NamespaceSelector == nil {
			continue
		}
		if s.Status.State == podtracev1alpha1.SessionStateCompleted ||
			s.Status.State == podtracev1alpha1.SessionStateFailed {
			continue
		}
		out = append(out, reconcile.Request{
			NamespacedName: client.ObjectKey{Namespace: s.Namespace, Name: s.Name},
		})
	}
	return out
}

// sessionTargets is the grant-authorized view of a session's targets.
// Everything downstream, node fan-out, Job arguments, per-namespace
// pod-read RBAC, must derive from this struct, never from the raw
// spec, so the tenancy boundary is enforced in exactly one place.
type sessionTargets struct {
	Nodes            []string
	Namespaces       []string
	PodRefs          []podtracev1alpha1.PodRef
	DeniedNamespaces []string
	PodRefNodes      map[string]string
	InvalidPodRefs   []string
}

// podRefKey is the PodRefNodes key for a ref, defaulting its namespace to the
// session's own.
func podRefKey(sessionNamespace string, ref podtracev1alpha1.PodRef) string {
	ns := ref.Namespace
	if ns == "" {
		ns = sessionNamespace
	}
	return ns + "/" + ref.Name
}

// forNode narrows the pod refs to the ones a node's Job can trace: refs bound
// to that node, plus refs not bound to any node yet, which may still land on
// it.
func (t sessionTargets) forNode(sessionNamespace, node string) sessionTargets {
	if len(t.PodRefNodes) == 0 {
		return t
	}
	out := t
	out.PodRefs = make([]podtracev1alpha1.PodRef, 0, len(t.PodRefs))
	for _, ref := range t.PodRefs {
		if bound, ok := t.PodRefNodes[podRefKey(sessionNamespace, ref)]; ok && bound != node {
			continue
		}
		out.PodRefs = append(out.PodRefs, ref)
	}
	return out
}

// resolveSessionTargets expands spec.selector / spec.podRefs into the
// set of node names hosting at least one matched pod, restricted to
// namespaces the session is authorized to target.
func (r *PodTraceSessionReconciler) resolveSessionTargets(ctx context.Context, s *podtracev1alpha1.PodTraceSession) (sessionTargets, error) {
	nodes := map[string]struct{}{}

	targetNamespaces, deniedNamespaces, err := ResolveNamespaceSelector(ctx, r.Client, s.Spec.NamespaceSelector, s.Namespace)
	if err != nil {
		return sessionTargets{}, err
	}
	selects := podtracev1alpha1.SelectorHasTerms(s.Spec.Selector)
	if !selects {
		targetNamespaces, deniedNamespaces = nil, nil
	}

	allowedPodRefs, deniedRefNamespaces, err := filterGrantedPodRefs(ctx, r.Client, s.Namespace, s.Spec.PodRefs)
	if err != nil {
		return sessionTargets{}, err
	}
	deniedNamespaces = mergeSortedNamespaceSets(deniedNamespaces, deniedRefNamespaces)

	if selects {
		sel, err := metav1.LabelSelectorAsSelector(s.Spec.Selector)
		if err != nil {
			return sessionTargets{}, fmt.Errorf("invalid selector: %w", err)
		}

		// Allowlist drives the namespace scope. Three cases:
		//
		//   targetNamespaces == nil  → selector unset on the CR; restrict
		//                              to the session's own namespace.
		//   targetNamespaces empty   → selector set but no namespaces
		//                              match; skip the List entirely (no
		//                              pods can be selected).
		//   targetNamespaces non-empty → list cluster-wide and filter the
		//                              results in-memory against the set.
		//
		// In-memory filtering after a cluster-wide List is cheaper than N
		// per-namespace Lists when the cached informer is cluster-scoped
		// (which it is for our manager).
		switch {
		case targetNamespaces == nil:
			listOpts := &client.ListOptions{LabelSelector: sel, Namespace: s.Namespace}
			var list corev1.PodList
			if err := r.List(ctx, &list, listOpts); err != nil {
				return sessionTargets{}, fmt.Errorf("list pods for selector: %w", err)
			}
			for _, p := range list.Items {
				if p.Spec.NodeName != "" && isPodEligible(&p) {
					nodes[p.Spec.NodeName] = struct{}{}
				}
			}
		case len(targetNamespaces) == 0:
		default:
			allowSet := make(map[string]struct{}, len(targetNamespaces))
			for _, ns := range targetNamespaces {
				allowSet[ns] = struct{}{}
			}
			listOpts := &client.ListOptions{LabelSelector: sel} // Namespace empty == cluster-wide
			var list corev1.PodList
			if err := r.List(ctx, &list, listOpts); err != nil {
				return sessionTargets{}, fmt.Errorf("list pods for selector: %w", err)
			}
			for _, p := range list.Items {
				if _, ok := allowSet[p.Namespace]; !ok {
					continue
				}
				if p.Spec.NodeName != "" && isPodEligible(&p) {
					nodes[p.Spec.NodeName] = struct{}{}
				}
			}
		}
	}

	podRefNodes := map[string]string{}
	for _, ref := range allowedPodRefs {
		ns := ref.Namespace
		if ns == "" {
			ns = s.Namespace
		}
		var pod corev1.Pod
		if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &pod); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return sessionTargets{}, fmt.Errorf("get pod %s/%s: %w", ns, ref.Name, err)
		}
		if pod.Spec.NodeName == "" {
			continue
		}
		podRefNodes[podRefKey(s.Namespace, ref)] = pod.Spec.NodeName
		if isPodEligible(&pod) {
			nodes[pod.Spec.NodeName] = struct{}{}
		}
	}

	out := make([]string, 0, len(nodes))
	for n := range nodes {
		out = append(out, n)
	}
	sort.Strings(out)
	return sessionTargets{
		Nodes:            out,
		Namespaces:       targetNamespaces,
		PodRefs:          allowedPodRefs,
		DeniedNamespaces: deniedNamespaces,
		PodRefNodes:      podRefNodes,
		InvalidPodRefs:   invalidPodRefs(s.Spec.PodRefs),
	}, nil
}

// sessionNamedNamespaces returns the namespaces the session's author named:
// those of its podRefs and the ones its namespaceSelector pins by name.
func sessionNamedNamespaces(s *podtracev1alpha1.PodTraceSession) map[string]struct{} {
	refNamespaces := make([]string, 0, len(s.Spec.PodRefs))
	for _, ref := range s.Spec.PodRefs {
		refNamespaces = append(refNamespaces, ref.Namespace)
	}
	return podtracev1alpha1.NamespacesNamedBy(s.Spec.NamespaceSelector, refNamespaces...)
}

// mergeSortedNamespaceSets unions two sorted namespace lists, keeping
// the result sorted and duplicate-free. Both inputs may be nil.
func mergeSortedNamespaceSets(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, ns := range a {
		set[ns] = struct{}{}
	}
	for _, ns := range b {
		set[ns] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// isPodEligible filters out pods the tracer cannot attach to: those in
// Pending (no pid/cgroup yet) or already terminated.
func isPodEligible(p *corev1.Pod) bool {
	switch p.Status.Phase {
	case corev1.PodRunning:
		return true
	default:
		return false
	}
}

// failSessionTerminally marks a session Failed with a CompletionTime stamp.
func (r *PodTraceSessionReconciler) failSessionTerminally(ctx context.Context, s *podtracev1alpha1.PodTraceSession, reason, message string) error {
	s.Status.State = podtracev1alpha1.SessionStateFailed
	if s.Status.CompletionTime == nil {
		now := metav1.Now()
		s.Status.CompletionTime = &now
	}
	r.setCondition(s, ConditionDegraded, metav1.ConditionTrue, reason, message)
	return r.Status().Update(ctx, s)
}

// resolveTracerConfig returns the "default" TracerConfig when present.
func (r *PodTraceSessionReconciler) resolveTracerConfig(ctx context.Context) (*podtracev1alpha1.TracerConfig, error) {
	var tc podtracev1alpha1.TracerConfig
	if err := r.Get(ctx, types.NamespacedName{Name: DefaultTracerConfigName}, &tc); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get TracerConfig %q: %w", DefaultTracerConfigName, err)
	}
	return &tc, nil
}

// heldSessionResync is how often a session waiting for a slot is looked at
// again.
const heldSessionResync = time.Minute

// holdForCapacity keeps a session that has not started Pending while a node
// it needs already runs maxConcurrentSessionsPerNode sessions, or its
// namespace runs maxActiveSessionsPerNamespace.
func (r *PodTraceSessionReconciler) holdForCapacity(ctx context.Context, session *podtracev1alpha1.PodTraceSession, tc *podtracev1alpha1.TracerConfig, nodes []string) (ctrl.Result, bool, error) {
	if len(session.Status.Jobs) > 0 {
		return ctrl.Result{}, false, nil
	}
	if cap := effectiveMaxConcurrentSessionsPerNode(tc); cap > 0 {
		exceeded, err := r.nodesAtCapacity(ctx, nodes, cap, session)
		if err != nil {
			return ctrl.Result{}, false, err
		}
		if len(exceeded) > 0 {
			return r.holdSession(ctx, session, reasonNodeCapacity,
				fmt.Sprintf("nodes at max concurrency (%d): %v", cap, exceeded), "no slot freed")
		}
	}
	if limit := effectiveMaxActiveSessionsPerNamespace(tc); limit > 0 {
		active, admitted, err := r.activeSessionsInNamespace(ctx, session)
		if err != nil {
			return ctrl.Result{}, false, err
		}
		if !admitted && active >= int(limit) {
			return r.holdSession(ctx, session, reasonNamespaceCapacity,
				fmt.Sprintf("namespace %s already runs %d session(s), the most TracerConfig %s allows at once", session.Namespace, active, tc.Name),
				"no session ended")
		}
	}
	return ctrl.Result{}, false, nil
}

// holdSession marks a session Pending on reason, or fails it once it has
// waited past the pending deadline.
func (r *PodTraceSessionReconciler) holdSession(ctx context.Context, session *podtracev1alpha1.PodTraceSession, reason, message, notHappened string) (ctrl.Result, bool, error) {
	if deadline := sessionPendingDeadline(session); !deadline.IsZero() && r.now().After(deadline) {
		return ctrl.Result{}, true, r.failSessionTerminally(ctx, session, reason+"DeadlineExceeded",
			fmt.Sprintf("%s; %s within %s of creation", message, notHappened, pendingMatchDeadline))
	}
	if session.Status.State == "" {
		session.Status.State = podtracev1alpha1.SessionStatePending
	}
	r.setCondition(session, ConditionDegraded, metav1.ConditionTrue, reason, message)
	_ = r.Status().Update(ctx, session)
	return ctrl.Result{RequeueAfter: heldSessionResync}, true, nil
}

// sessionJobRunning reports whether a session Job still holds its slot: it
// has neither succeeded nor failed past its backoff limit, so a Job that is
// retrying a failed pod still counts.
func sessionJobRunning(j *batchv1.Job) bool {
	return !jobSucceeded(j) && !jobFailed(j)
}

// ownSessionJob reports whether j is one of s's own Jobs. Its name derives
// from the session's UID, which a later session of the same name does not
// share.
func ownSessionJob(j *batchv1.Job, s *podtracev1alpha1.PodTraceSession) bool {
	return j.Name == SessionJobName(s.UID, j.Labels[LabelNodeName])
}

// nodesAtCapacity returns the subset of the candidate node list whose
// current active-session Job count, not counting self's own Jobs, is >= cap.
func (r *PodTraceSessionReconciler) nodesAtCapacity(ctx context.Context, candidates []string, cap int32, self *podtracev1alpha1.PodTraceSession) ([]string, error) {
	namespaces, err := sessionSystemNamespaces(ctx, r.Client, r.SystemNamespace)
	if err != nil {
		return nil, err
	}
	counts := map[string]int32{}
	for _, ns := range namespaces {
		var jobs batchv1.JobList
		if err := r.reader().List(ctx, &jobs, client.InNamespace(ns), client.MatchingLabels{
			LabelManagedBy: ManagedByValue,
			LabelComponent: ComponentSession,
		}); err != nil {
			return nil, fmt.Errorf("list session Jobs in %s: %w", ns, err)
		}
		for i := range jobs.Items {
			j := &jobs.Items[i]
			node, ok := j.Labels[LabelNodeName]
			if !ok || !sessionJobRunning(j) || ownSessionJob(j, self) {
				continue
			}
			counts[node]++
		}
	}

	var over []string
	for _, n := range candidates {
		if counts[n] >= cap {
			over = append(over, n)
		}
	}
	return over, nil
}

// activeSessionsInNamespace counts the other sessions of s's namespace that
// have a running Job, and reports whether s itself already has one: a session
// that runs is never held back by the namespace bound.
func (r *PodTraceSessionReconciler) activeSessionsInNamespace(ctx context.Context, s *podtracev1alpha1.PodTraceSession) (int, bool, error) {
	namespaces, err := sessionSystemNamespaces(ctx, r.Client, r.SystemNamespace)
	if err != nil {
		return 0, false, err
	}
	others := map[string]struct{}{}
	admitted := false
	for _, ns := range namespaces {
		var jobs batchv1.JobList
		if err := r.reader().List(ctx, &jobs, client.InNamespace(ns), client.MatchingLabels{
			LabelManagedBy: ManagedByValue,
			LabelComponent: ComponentSession,
			LabelSessionNS: s.Namespace,
		}); err != nil {
			return 0, false, fmt.Errorf("list session Jobs in %s: %w", ns, err)
		}
		for i := range jobs.Items {
			job := &jobs.Items[i]
			if !sessionJobRunning(job) {
				continue
			}
			if ownSessionJob(job, s) {
				admitted = true
				continue
			}
			session := job.Labels[LabelSessionUID]
			if session == "" {
				session = job.Labels[LabelSessionName]
			}
			others[session] = struct{}{}
		}
	}
	return len(others), admitted, nil
}

// sessionSystemNamespaces returns the namespaces session Jobs and their
// staging Secrets can legitimately live in: every fleet's system namespace
// plus the operator's own.
func sessionSystemNamespaces(ctx context.Context, c client.Reader, operatorNamespace string) ([]string, error) {
	namespaces, err := fleetSystemNamespaces(ctx, c, operatorNamespace)
	if err != nil {
		return nil, err
	}
	for _, ns := range namespaces {
		if ns == operatorNamespace {
			return namespaces, nil
		}
	}
	namespaces = append(namespaces, operatorNamespace)
	sort.Strings(namespaces)
	return namespaces, nil
}

// effectiveMaxConcurrentSessionsPerNode returns the cap from TracerConfig
// or a sensible default (0 = no cap) when no TracerConfig exists.
func effectiveMaxConcurrentSessionsPerNode(tc *podtracev1alpha1.TracerConfig) int32 {
	if tc == nil {
		return 0
	}
	return tc.Spec.MaxConcurrentSessionsPerNode
}

// effectiveMaxActiveSessionsPerNamespace returns the namespace bound, 0 for
// none.
func effectiveMaxActiveSessionsPerNamespace(tc *podtracev1alpha1.TracerConfig) int32 {
	if tc == nil {
		return 0
	}
	return tc.Spec.Session.MaxActiveSessionsPerNamespace
}

// sessionJobNamespaces returns every namespace a session Job can be in: the
// namespaces resolved on this pass plus every fleet's system namespace and the
// operator's own.
func (r *PodTraceSessionReconciler) sessionJobNamespaces(ctx context.Context, resolved []string) ([]string, error) {
	namespaces, err := sessionSystemNamespaces(ctx, r.Client, r.SystemNamespace)
	if err != nil {
		return nil, err
	}
	return mergeSortedNamespaceSets(namespaces, sortedCopy(resolved)), nil
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// sessionJobVanishedMessage marks a node whose Job was recorded running but
// was removed, for example by a short ttlSecondsAfterFinished, before a pass
// saw how it ended. The node is done: creating its Job again would trace the
// node a second time.
const sessionJobVanishedMessage = "Job removed before its outcome was recorded"

// ensureJobs creates one Job per target node.
func (r *PodTraceSessionReconciler) ensureJobs(ctx context.Context, s *podtracev1alpha1.PodTraceSession, resolved sessionTracerConfigs, targets sessionTargets, completedNodes map[string]struct{}) ([]batchv1.Job, error) {
	namespaces, err := r.sessionJobNamespaces(ctx, resolved.namespaces)
	if err != nil {
		return nil, err
	}
	existing, err := r.ownedSessionJobs(ctx, s, namespaces)
	if err != nil {
		return nil, err
	}
	placed := make(map[string]struct{}, len(existing))
	for i := range existing {
		placed[existing[i].Labels[LabelNodeName]] = struct{}{}
	}
	recorded := map[string]struct{}{}
	for i := range s.Status.Jobs {
		if !s.Status.Jobs[i].Completed && s.Status.Jobs[i].Node != "" {
			recorded[s.Status.Jobs[i].Node] = struct{}{}
		}
	}
	for _, node := range targets.Nodes {
		if _, done := completedNodes[node]; done {
			continue
		}
		if _, ok := placed[node]; ok {
			continue
		}
		if _, ok := recorded[node]; ok {
			gone, err := r.sessionJobGone(ctx, s, node, namespaces)
			if err != nil {
				return nil, err
			}
			if gone {
				markSessionJobVanished(s, node)
			}
			continue
		}
		nodeConfig := resolved.forNode(node)
		if nodeConfig == nil {
			return nil, fmt.Errorf("no TracerConfig resolved for node %s", node)
		}
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name:      SessionJobName(s.UID, node),
				Namespace: resolved.namespaceForNode(node, r.SystemNamespace),
			},
		}
		if _, err := controllerutil.CreateOrUpdate(ctx, r.writer(), job, func() error {
			job.Labels = mergeLabels(job.Labels, map[string]string{
				LabelManagedBy:    ManagedByValue,
				LabelComponent:    ComponentSession,
				LabelSessionName:  s.Name,
				LabelSessionNS:    s.Namespace,
				LabelSessionUID:   string(s.UID),
				LabelNodeName:     node,
				LabelTracerConfig: nodeConfig.Name,
			})
			if job.Spec.Template.Spec.Containers == nil {
				job.Spec = buildSessionJobSpec(s, nodeConfig, node, targets)
				applyObjectStoreCredentialPolicyEnv(&job.Spec.Template.Spec, objectStoreCredentialPolicy(s, r.SystemNamespace))
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("ensure Job for node %s: %w", node, err)
		}
	}

	return r.ownedSessionJobs(ctx, s, namespaces)
}

// sessionJobGone confirms against the API server, not the cache, that the
// node's Job exists in none of the namespaces.
func (r *PodTraceSessionReconciler) sessionJobGone(ctx context.Context, s *podtracev1alpha1.PodTraceSession, node string, namespaces []string) (bool, error) {
	name := SessionJobName(s.UID, node)
	for _, ns := range namespaces {
		var job batchv1.Job
		err := r.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &job)
		if err == nil {
			return false, nil
		}
		if !apierrors.IsNotFound(err) {
			return false, fmt.Errorf("get Job %s/%s: %w", ns, name, err)
		}
	}
	return true, nil
}

// markSessionJobVanished records the node's Job as finished with
// sessionJobVanishedMessage, so mergeSessionJobRefs carries it forward.
func markSessionJobVanished(s *podtracev1alpha1.PodTraceSession, node string) {
	for i := range s.Status.Jobs {
		if s.Status.Jobs[i].Node == node {
			s.Status.Jobs[i].Completed = true
			s.Status.Jobs[i].Message = sessionJobVanishedMessage
		}
	}
}

// ownedSessionJobs lists this session's Jobs in the given system namespaces.
// The labels carry only the session's name, which a later session of the same
// name reuses, so a Job also has to carry the name this session's UID gives it.
func (r *PodTraceSessionReconciler) ownedSessionJobs(ctx context.Context, s *podtracev1alpha1.PodTraceSession, namespaces []string) ([]batchv1.Job, error) {
	var owned []batchv1.Job
	for _, ns := range namespaces {
		var inNS batchv1.JobList
		if err := r.List(ctx, &inNS, client.InNamespace(ns), client.MatchingLabels{
			LabelManagedBy:   ManagedByValue,
			LabelComponent:   ComponentSession,
			LabelSessionName: s.Name,
			LabelSessionNS:   s.Namespace,
		}); err != nil {
			return nil, fmt.Errorf("list owned Jobs in %s: %w", ns, err)
		}
		for i := range inNS.Items {
			if inNS.Items[i].Name == SessionJobName(s.UID, inNS.Items[i].Labels[LabelNodeName]) {
				owned = append(owned, inNS.Items[i])
			}
		}
	}
	return owned, nil
}

// stopRevokedJobs deletes every running Job of the session that traces a
// foreign namespace which no longer grants the session's namespace, and
// returns those namespaces.
func (r *PodTraceSessionReconciler) stopRevokedJobs(ctx context.Context, s *podtracev1alpha1.PodTraceSession, namespaces []string) ([]string, error) {
	jobs, err := r.ownedSessionJobs(ctx, s, namespaces)
	if err != nil {
		return nil, err
	}
	verdicts := map[string]bool{}
	revoked := map[string]struct{}{}
	policy := metav1.DeletePropagationBackground
	for i := range jobs {
		job := &jobs[i]
		if jobSucceeded(job) || jobFailed(job) {
			continue
		}
		var withdrawn []string
		for _, ns := range sessionJobTracedNamespaces(job) {
			if ns == s.Namespace {
				continue
			}
			gone, seen := verdicts[ns]
			if !seen {
				gone, err = r.namespaceWithdrewGrant(ctx, ns, s.Namespace)
				if err != nil {
					return nil, err
				}
				verdicts[ns] = gone
			}
			if gone {
				withdrawn = append(withdrawn, ns)
			}
		}
		if len(withdrawn) == 0 {
			continue
		}
		if err := r.Delete(ctx, job, &client.DeleteOptions{PropagationPolicy: &policy}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("stop Job %s/%s after a withdrawn grant: %w", job.Namespace, job.Name, err)
		}
		for _, ns := range withdrawn {
			revoked[ns] = struct{}{}
		}
	}
	out := make([]string, 0, len(revoked))
	for ns := range revoked {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out, nil
}

// stopRunningSessionJobs deletes, with their pods, every Job of the session
// that has not finished, and returns how many it stopped.
func (r *PodTraceSessionReconciler) stopRunningSessionJobs(ctx context.Context, s *podtracev1alpha1.PodTraceSession) (int, error) {
	namespaces, err := r.sessionJobNamespaces(ctx, nil)
	if err != nil {
		return 0, err
	}
	jobs, err := r.ownedSessionJobs(ctx, s, namespaces)
	if err != nil {
		return 0, err
	}
	stopped := 0
	for i := range jobs {
		job := &jobs[i]
		if jobSucceeded(job) || jobFailed(job) {
			continue
		}
		if err := r.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil && !apierrors.IsNotFound(err) {
			return stopped, fmt.Errorf("stop Job %s/%s: %w", job.Namespace, job.Name, err)
		}
		stopped++
	}
	return stopped, nil
}

// tracerConfigWithdrawn returns the resolution error when the TracerConfig
// governing one of nodes now refuses the session, and nil when it still
// accepts it or merely no longer resolves.
func (r *PodTraceSessionReconciler) tracerConfigWithdrawn(ctx context.Context, s *podtracev1alpha1.PodTraceSession, nodes []string) (*errNoTracerConfig, error) {
	if len(nodes) == 0 {
		return nil, nil
	}
	_, err := r.resolveSessionTracerConfigs(ctx, s, nodes)
	if err == nil {
		return nil, nil
	}
	var missing *errNoTracerConfig
	if !errors.As(err, &missing) {
		return nil, err
	}
	if !missing.withdrawsSession() {
		return nil, nil
	}
	return missing, nil
}

// runningJobNodes returns, sorted, the nodes whose session Job has not
// finished.
func runningJobNodes(jobs []batchv1.Job) []string {
	seen := map[string]struct{}{}
	for i := range jobs {
		if jobSucceeded(&jobs[i]) || jobFailed(&jobs[i]) {
			continue
		}
		if node := jobs[i].Labels[LabelNodeName]; node != "" {
			seen[node] = struct{}{}
		}
	}
	nodes := make([]string, 0, len(seen))
	for node := range seen {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	return nodes
}

// namespaceWithdrewGrant reports whether namespace still exists but no longer
// lets source trace it.
func (r *PodTraceSessionReconciler) namespaceWithdrewGrant(ctx context.Context, namespace, source string) (bool, error) {
	var ns corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: namespace}, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get namespace %q for grant check: %w", namespace, err)
	}
	if ns.DeletionTimestamp != nil {
		return false, nil
	}
	return !podtracev1alpha1.NamespaceAllowsTracingFrom(&ns, source), nil
}

// sessionJobTracedNamespaces reads, from the arguments a session Job was
// built with, every namespace whose pods it traces.
func sessionJobTracedNamespaces(job *batchv1.Job) []string {
	set := map[string]struct{}{}
	for _, container := range job.Spec.Template.Spec.Containers {
		if container.Name != sessionContainerName {
			continue
		}
		args := container.Args
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "--namespace":
				set[args[i+1]] = struct{}{}
			case "--namespaces":
				for _, ns := range strings.Split(args[i+1], ",") {
					set[ns] = struct{}{}
				}
			case "--pods":
				for _, ref := range strings.Split(args[i+1], ",") {
					if ns, _, ok := strings.Cut(ref, "/"); ok {
						set[ns] = struct{}{}
					}
				}
			}
		}
	}
	delete(set, "")
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// publishSecretReport moves a terminal session's staged reports into its
// reportRef Secret and records the outcome on the ReportUploaded condition,
// which reconcileTerminalSession retries until the TTL deletes the session.
func (r *PodTraceSessionReconciler) publishSecretReport(ctx context.Context, s *podtracev1alpha1.PodTraceSession) {
	if !reportSinkIsSecret(s) || secretReportSettled(s) {
		return
	}
	namespaces, err := sessionSystemNamespaces(ctx, r.Client, r.SystemNamespace)
	if err == nil {
		err = publishSessionSecretReport(ctx, r.Client, r.reader(), s, namespaces)
	}
	var conflict *reportObjectConflictError
	switch {
	case err == nil:
		_, name := reportRefResource(s.Spec.ReportRef)
		r.setCondition(s, ConditionReportUploaded, metav1.ConditionTrue, "Published",
			fmt.Sprintf("report written to Secret %s/%s", s.Namespace, name))
	case errors.Is(err, errNothingStaged):
		r.setCondition(s, ConditionReportUploaded, metav1.ConditionFalse, reasonNothingStaged, err.Error())
	case errors.As(err, &conflict):
		r.setCondition(s, ConditionReportUploaded, metav1.ConditionFalse, reasonReportObjectConflict, err.Error())
	default:
		log.FromContext(ctx).Error(err, "publish session report Secret")
		r.setCondition(s, ConditionReportUploaded, metav1.ConditionFalse, "PublishFailed", err.Error())
	}
}

const (
	reasonNothingStaged        = "NothingStaged"
	reasonReportObjectConflict = "ReportObjectConflict"
)

// secretReportSettled reports whether publishing is over: the report was
// written, or it never can be. Only a failed write is retried.
func secretReportSettled(s *podtracev1alpha1.PodTraceSession) bool {
	for i := range s.Status.Conditions {
		c := &s.Status.Conditions[i]
		if c.Type == ConditionReportUploaded {
			return c.Status == metav1.ConditionTrue || c.Reason == reasonNothingStaged || c.Reason == reasonReportObjectConflict
		}
	}
	return false
}

// reconcileTerminalSession retries an unpublished Secret report and handles
// TTL-driven cleanup.
func (r *PodTraceSessionReconciler) reconcileTerminalSession(ctx context.Context, s *podtracev1alpha1.PodTraceSession) (ctrl.Result, error) {
	if s.Status.CompletionTime == nil {
		return ctrl.Result{}, nil
	}
	running, err := r.enforceGrantsOnTerminalSession(ctx, s)
	if err != nil {
		return ctrl.Result{}, err
	}
	ttl := sessionTTL(s)
	deadline := s.Status.CompletionTime.Add(time.Duration(ttl) * time.Second)
	if time.Now().Before(deadline) {
		if reportSinkIsSecret(s) && !secretReportSettled(s) {
			r.publishSecretReport(ctx, s)
			if err := r.Status().Update(ctx, s); err != nil && !apierrors.IsConflict(err) {
				return ctrl.Result{}, fmt.Errorf("update status: %w", err)
			}
			if !secretReportSettled(s) {
				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
		}
		if wait := time.Until(deadline); !running || wait < terminalSessionJobPoll {
			return ctrl.Result{RequeueAfter: wait}, nil
		}
		return ctrl.Result{RequeueAfter: terminalSessionJobPoll}, nil
	}
	if err := r.Delete(ctx, s); err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, fmt.Errorf("delete expired session: %w", err)
	}
	return ctrl.Result{}, nil
}

// terminalSessionJobPoll is how often a terminal session whose Jobs still run
// re-checks the cross-namespace grants those Jobs trace under.
const terminalSessionJobPoll = 5 * time.Second

// enforceGrantsOnTerminalSession keeps withdrawing consent effective after the
// session ended: a session turns Failed as soon as one node fails, while the
// Jobs on its other nodes run on to their deadline.
func (r *PodTraceSessionReconciler) enforceGrantsOnTerminalSession(ctx context.Context, s *podtracev1alpha1.PodTraceSession) (bool, error) {
	namespaces, err := r.sessionJobNamespaces(ctx, nil)
	if err != nil {
		return false, err
	}
	jobs, err := r.ownedSessionJobs(ctx, s, namespaces)
	if err != nil {
		return false, err
	}
	running := 0
	for i := range jobs {
		if !jobSucceeded(&jobs[i]) && !jobFailed(&jobs[i]) {
			running++
		}
	}
	if running == 0 {
		return false, nil
	}
	if withdrawn, err := r.tracerConfigWithdrawn(ctx, s, runningJobNodes(jobs)); err != nil {
		return false, err
	} else if withdrawn != nil {
		if _, err := r.stopRunningSessionJobs(ctx, s); err != nil {
			return false, err
		}
		r.setCondition(s, ConditionReconciled, metav1.ConditionTrue, "TracerConfigWithdrawn",
			fmt.Sprintf("%v; stopped the session Jobs that still ran under it", withdrawn))
		if err := r.Status().Update(ctx, s); err != nil && !apierrors.IsConflict(err) {
			return false, fmt.Errorf("update status: %w", err)
		}
		return false, nil
	}
	revoked, err := r.stopRevokedJobs(ctx, s, namespaces)
	if err != nil {
		return false, err
	}
	if len(revoked) == 0 {
		return true, nil
	}
	if err := deleteSessionPodReadRBAC(ctx, r.Client, s, revoked); err != nil {
		return false, err
	}
	r.setCondition(s, ConditionReconciled, metav1.ConditionTrue, "CrossNamespaceGrantRevoked",
		fmt.Sprintf("namespace(s) %v no longer grant %q through the %s annotation; stopped the session Jobs that still traced them",
			revoked, s.Namespace, podtracev1alpha1.AllowTracingFromAnnotation))
	if err := r.Status().Update(ctx, s); err != nil && !apierrors.IsConflict(err) {
		return false, fmt.Errorf("update status: %w", err)
	}
	return true, nil
}

func sessionTTL(s *podtracev1alpha1.PodTraceSession) int32 {
	if s.Spec.TTLSecondsAfterFinished != nil {
		return *s.Spec.TTLSecondsAfterFinished
	}
	return 300
}

// setCondition mirrors TracerConfigReconciler.setCondition.
func (r *PodTraceSessionReconciler) setCondition(s *podtracev1alpha1.PodTraceSession, condType string, status metav1.ConditionStatus, reason, message string) {
	s.Status.Conditions = upsertCondition(s.Status.Conditions, metav1.Condition{
		Type:               condType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: metav1.Now(),
		ObservedGeneration: s.Generation,
	})
}

func systemNamespaceForSession(tc *podtracev1alpha1.TracerConfig, fallback string) string {
	if tc != nil && tc.Spec.SystemNamespace != "" {
		return tc.Spec.SystemNamespace
	}
	return fallback
}

// noTargetsMessage explains a session stored, before the schema refused it,
// with nothing to trace.
const noTargetsMessage = "nothing to trace: spec.selector needs matchLabels or matchExpressions (an empty selector would match every pod), or spec.podRefs must name a pod"
