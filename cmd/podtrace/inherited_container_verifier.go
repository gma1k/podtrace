package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/cri"
	"github.com/gma1k/podtrace/internal/ebpf"
	tracerpkg "github.com/gma1k/podtrace/internal/ebpf/tracer"
	"github.com/gma1k/podtrace/internal/kubernetes"
	"github.com/gma1k/podtrace/internal/logger"
)

const (
	inheritedVerifyRetry     = time.Second
	inheritedVerifyMaxChecks = 30
	inheritedVerifyTimeout   = 5 * time.Second
	inheritedVerdictLimit    = 4096
)

type podGetter func(ctx context.Context, namespace, name string) (*corev1.Pod, error)

// containerRuntime is the node's container runtime, asked who a container is.
type containerRuntime interface {
	ContainerIdentity(ctx context.Context, containerID string) (cri.ContainerIdentity, error)
	Close() error
}

type parentTargetLookup interface {
	parentTarget(parent uint64) (namespace, pod, path string, ok bool)
}

type inheritedCheck struct {
	child, parent uint64
}

type inheritedVerdict struct {
	verdict tracerpkg.InheritedCgroupVerdict
	checks  int
	next    time.Time
	queued  bool
}

// inheritedContainerVerifier lets a restart of the selected container be
// followed from its first event while keeping every other container of the
// pod out.
type inheritedContainerVerifier struct {
	container string
	parents   parentTargetLookup
	runtime   containerRuntime
	getPod    podGetter
	now       func() time.Time
	retry     time.Duration
	maxChecks int

	mu       sync.Mutex
	verdicts map[uint64]*inheritedVerdict
	queue    chan inheritedCheck
	warnOnce sync.Once

	runtimeErr error
	apiErr     error
}

func newInheritedContainerVerifier(container string, parents parentTargetLookup, runtime containerRuntime, getPod podGetter) *inheritedContainerVerifier {
	return &inheritedContainerVerifier{
		container: container,
		parents:   parents,
		runtime:   runtime,
		getPod:    getPod,
		now:       time.Now,
		retry:     inheritedVerifyRetry,
		maxChecks: inheritedVerifyMaxChecks,
		verdicts:  make(map[uint64]*inheritedVerdict),
		queue:     make(chan inheritedCheck, 64),
	}
}

// Verdict answers the tracer without blocking: a cgroup not yet checked is
// queued for the background check and dropped for now.
func (v *inheritedContainerVerifier) Verdict(child, parent uint64) tracerpkg.InheritedCgroupVerdict {
	if v.runtime == nil && v.getPod == nil {
		v.warnNoLookup()
		return tracerpkg.InheritedCgroupRefuse
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	vd, ok := v.verdicts[child]
	if !ok {
		v.pruneLocked()
		vd = &inheritedVerdict{}
		v.verdicts[child] = vd
	}
	if vd.verdict != tracerpkg.InheritedCgroupUndecided {
		return vd.verdict
	}
	if vd.queued || v.now().Before(vd.next) {
		return tracerpkg.InheritedCgroupUndecided
	}
	select {
	case v.queue <- inheritedCheck{child: child, parent: parent}:
		vd.queued = true
	default:
	}
	return tracerpkg.InheritedCgroupUndecided
}

func (v *inheritedContainerVerifier) pruneLocked() {
	if len(v.verdicts) < inheritedVerdictLimit {
		return
	}
	for id, vd := range v.verdicts {
		if vd.verdict == tracerpkg.InheritedCgroupRefuse {
			delete(v.verdicts, id)
		}
	}
}

func (v *inheritedContainerVerifier) warnNoLookup() {
	v.warnOnce.Do(func() {
		fields := []zap.Field{zap.String("container", v.container)}
		if v.runtimeErr != nil {
			fields = append(fields, zap.NamedError("runtime_error", v.runtimeErr))
		}
		if v.apiErr != nil {
			fields = append(fields, zap.NamedError("api_error", v.apiErr))
		}
		logger.Warn("Neither the container runtime nor the Kubernetes API can tell which container a restarted container cgroup belongs to; "+
			"with --container set, containers that start after tracing began are not traced", fields...)
	})
}

func (v *inheritedContainerVerifier) runtimeUsable() bool {
	return v.runtime != nil && v.runtimeErr == nil
}

func (v *inheritedContainerVerifier) apiUsable() bool { return v.getPod != nil && v.apiErr == nil }

func (v *inheritedContainerVerifier) run(ctx context.Context) {
	if v.runtime != nil {
		defer func() { _ = v.runtime.Close() }()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-v.queue:
			v.record(c.child, v.check(ctx, c))
		}
	}
}

func (v *inheritedContainerVerifier) record(child uint64, verdict tracerpkg.InheritedCgroupVerdict) {
	v.mu.Lock()
	defer v.mu.Unlock()
	vd, ok := v.verdicts[child]
	if !ok {
		vd = &inheritedVerdict{}
		v.verdicts[child] = vd
	}
	vd.queued = false
	vd.checks++
	switch {
	case verdict != tracerpkg.InheritedCgroupUndecided:
		vd.verdict = verdict
	case vd.checks >= v.maxChecks:
		vd.verdict = tracerpkg.InheritedCgroupRefuse
	default:
		vd.next = v.now().Add(v.retry)
	}
}

func (v *inheritedContainerVerifier) check(ctx context.Context, c inheritedCheck) tracerpkg.InheritedCgroupVerdict {
	namespace, podName, parentPath, ok := v.parents.parentTarget(c.parent)
	if !ok || parentPath == "" {
		return tracerpkg.InheritedCgroupRefuse
	}
	dir, found := childCgroupDir(parentPath, c.child)
	if !found {
		return tracerpkg.InheritedCgroupRefuse
	}
	id := containerIDFromCgroupDir(dir)
	if id == "" {
		return tracerpkg.InheritedCgroupRefuse
	}
	lookupCtx, cancel := context.WithTimeout(ctx, inheritedVerifyTimeout)
	defer cancel()
	if v.runtimeUsable() {
		if verdict, decided := v.checkRuntime(lookupCtx, namespace, podName, id); decided {
			return verdict
		}
	}
	verdict := tracerpkg.InheritedCgroupUndecided
	if v.apiUsable() {
		verdict = v.checkPodStatus(lookupCtx, namespace, podName, id)
	}
	if !v.runtimeUsable() && !v.apiUsable() {
		v.warnNoLookup()
		return tracerpkg.InheritedCgroupRefuse
	}
	return verdict
}

// checkRuntime asks the container runtime who the container is.
func (v *inheritedContainerVerifier) checkRuntime(ctx context.Context, namespace, podName, id string) (tracerpkg.InheritedCgroupVerdict, bool) {
	identity, err := v.runtime.ContainerIdentity(ctx, id)
	switch {
	case err == nil:
	case errors.Is(err, cri.ErrContainerNotFound):
		return tracerpkg.InheritedCgroupUndecided, false
	case errors.Is(err, cri.ErrRuntimeUnusable):
		v.runtimeErr = err
		logger.Debug("Container runtime cannot be asked who a restarted container is; not asking it again", zap.Error(err))
		return tracerpkg.InheritedCgroupUndecided, false
	default:
		logger.Debug("Container runtime lookup failed; will retry",
			zap.String("container_id", id), zap.Error(err))
		return tracerpkg.InheritedCgroupUndecided, false
	}
	if identity.PodNamespace != namespace || identity.PodName != podName {
		logger.Debug("Not tracing a container the runtime places in another pod than the targeted one",
			zap.String("namespace", namespace), zap.String("pod", podName),
			zap.String("runtime_namespace", identity.PodNamespace), zap.String("runtime_pod", identity.PodName))
		return tracerpkg.InheritedCgroupRefuse, true
	}
	return v.verdictForName(namespace, podName, identity.Name), true
}

// checkPodStatus asks the pod's status which container carries the ID.
func (v *inheritedContainerVerifier) checkPodStatus(ctx context.Context, namespace, podName, id string) tracerpkg.InheritedCgroupVerdict {
	pod, err := v.getPod(ctx, namespace, podName)
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
			v.apiErr = err
			logger.Debug("Not allowed to read the target pod; not asking the Kubernetes API again",
				zap.String("namespace", namespace), zap.String("pod", podName), zap.Error(err))
			return tracerpkg.InheritedCgroupUndecided
		}
		logger.Debug("Reading the target pod failed; will retry",
			zap.String("namespace", namespace), zap.String("pod", podName), zap.Error(err))
		return tracerpkg.InheritedCgroupUndecided
	}
	if pod == nil {
		return tracerpkg.InheritedCgroupUndecided
	}
	name, known := containerNameForID(pod, id)
	if !known {
		return tracerpkg.InheritedCgroupUndecided
	}
	return v.verdictForName(namespace, podName, name)
}

func (v *inheritedContainerVerifier) verdictForName(namespace, podName, name string) tracerpkg.InheritedCgroupVerdict {
	if name == v.container {
		return tracerpkg.InheritedCgroupAdmit
	}
	logger.Debug("Not tracing a container that started under a targeted pod: it is not the selected container",
		zap.String("namespace", namespace), zap.String("pod", podName),
		zap.String("container", name), zap.String("selected", v.container))
	return tracerpkg.InheritedCgroupRefuse
}

// childCgroupDir finds the directory under parentPath whose cgroup id is
// child.
func childCgroupDir(parentPath string, child uint64) (string, bool) {
	entries, err := os.ReadDir(parentPath)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.IsDir() {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Ino == child {
			return e.Name(), true
		}
	}
	return "", false
}

// containerIDFromCgroupDir extracts the container ID a runtime names a
// container cgroup after: "cri-containerd-<id>.scope", "crio-<id>.scope",
// "docker-<id>.scope" or a bare "<id>" under cgroupfs.
func containerIDFromCgroupDir(dir string) string {
	trimmed := strings.TrimSuffix(dir, ".scope")
	for _, prefix := range []string{"cri-containerd-", "crio-", "docker-", "containerd-"} {
		if rest, ok := strings.CutPrefix(trimmed, prefix); ok {
			trimmed = rest
			break
		}
	}
	if len(trimmed) != 64 {
		return ""
	}
	for _, r := range trimmed {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return trimmed
}

// containerNameForID returns the name of the pod's container, init
// container or ephemeral container whose status carries the container ID.
func containerNameForID(pod *corev1.Pod, id string) (string, bool) {
	match := func(statuses []corev1.ContainerStatus) (string, bool) {
		for _, cs := range statuses {
			raw := cs.ContainerID
			if i := strings.Index(raw, "://"); i >= 0 {
				raw = raw[i+3:]
			}
			if raw == id {
				return cs.Name, true
			}
		}
		return "", false
	}
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.ContainerStatuses,
		pod.Status.InitContainerStatuses,
		pod.Status.EphemeralContainerStatuses,
	} {
		if name, ok := match(statuses); ok {
			return name, true
		}
	}
	return "", false
}

// resolverPodGetter reads pods through the resolver's clientset, or returns
// nil when the resolver has none.
func resolverPodGetter(resolver any) podGetter {
	provider, ok := resolver.(kubernetes.ClientsetProvider)
	if !ok {
		return nil
	}
	clientset := provider.GetClientset()
	if clientset == nil {
		return nil
	}
	return func(ctx context.Context, namespace, name string) (*corev1.Pod, error) {
		return clientset.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	}
}

// lazyCRIRuntime dials the node's container runtime on first use, from the
// verifier's goroutine, so a run that never sees a restart never dials it.
type lazyCRIRuntime struct {
	dial     func() (*cri.Resolver, error)
	resolver *cri.Resolver
	err      error
	dialed   bool
}

// nodeContainerRuntime returns the node's container runtime, or nil when
// CRI lookups are switched off with PODTRACE_CRI_RESOLVE=false.
func nodeContainerRuntime() containerRuntime {
	if !config.CRIResolveEnabled() {
		return nil
	}
	return &lazyCRIRuntime{dial: cri.NewResolver}
}

func (l *lazyCRIRuntime) ContainerIdentity(ctx context.Context, containerID string) (cri.ContainerIdentity, error) {
	if !l.dialed {
		l.dialed = true
		l.resolver, l.err = l.dial()
	}
	if l.err != nil {
		return cri.ContainerIdentity{}, errors.Join(cri.ErrRuntimeUnusable, l.err)
	}
	return l.resolver.ContainerIdentity(ctx, containerID)
}

func (l *lazyCRIRuntime) Close() error {
	if l.resolver == nil {
		return nil
	}
	return l.resolver.Close()
}

type inheritedCgroupFilterSetter interface {
	SetInheritedCgroupFilter(tracerpkg.InheritedCgroupFilter)
}

// narrowRestartInheritance installs the verifier when only one container of
// each target pod is traced. Tracing whole pods needs no filter.
func narrowRestartInheritance(ctx context.Context, tr ebpf.TracerInterface, container string, parents parentTargetLookup, runtime containerRuntime, getPod podGetter) {
	if container == "" {
		return
	}
	setter, ok := tr.(inheritedCgroupFilterSetter)
	if !ok {
		return
	}
	v := newInheritedContainerVerifier(container, parents, runtime, getPod)
	if runtime != nil || getPod != nil {
		go v.run(ctx)
	}
	setter.SetInheritedCgroupFilter(v.Verdict)
}
