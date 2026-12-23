package kubernetes

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

type KubernetesContext struct {
	SourceNamespace  string
	SourceLabels     map[string]string
	TargetNamespace  string
	TargetPodName    string
	TargetLabels     map[string]string
	ServiceName      string
	ServiceNamespace string
	IsExternal       bool
}

type EnrichedEvent struct {
	*events.Event
	KubernetesContext *KubernetesContext
}

type PodMetadata struct {
	Name      string
	Namespace string
	Labels    map[string]string
	IP        string
}

type ServiceMetadata struct {
	Name      string
	Namespace string
	Port      int
}

type cacheEntry struct {
	data      interface{}
	expiresAt time.Time
}

// negativeCacheTTL bounds how long a "this IP is not a pod" result is cached.
const negativeCacheTTL = 30 * time.Second

type ContextEnricher struct {
	clientset       kubernetes.Interface
	podCache        *podIPCache
	podInfo         *PodInfo
	serviceResolver *ServiceResolver
	cacheTTL        time.Duration
	informerCache   *InformerCache

	podListForbidden atomic.Bool
}

func NewContextEnricher(clientset kubernetes.Interface, podInfo *PodInfo) *ContextEnricher {
	return NewScopedContextEnricher(clientset, podInfo, nil)
}

// NewScopedContextEnricher builds an enricher whose informers fall back to
// the given namespaces when the identity may not list cluster-wide, as a
// session Job's ServiceAccount, which may read only its target namespaces.
func NewScopedContextEnricher(clientset kubernetes.Interface, podInfo *PodInfo, namespaces []string) *ContextEnricher {
	ttl := time.Duration(getIntEnvOrDefault("PODTRACE_K8S_CACHE_TTL", 300)) * time.Second
	ic := NewScopedInformerCache(clientset, namespaces)
	ce := &ContextEnricher{
		clientset:       clientset,
		podCache:        newPodIPCache(maxPodIPCacheEntries),
		podInfo:         podInfo,
		serviceResolver: NewServiceResolverWithCache(clientset, ic),
		cacheTTL:        ttl,
		informerCache:   ic,
	}
	ce.serviceResolver.ownerNamespace = ce.ownerNamespace
	return ce
}

// ownerNamespace returns the namespace of the pod that holds ip, or "" when
// none is known.
func (ce *ContextEnricher) ownerNamespace(ctx context.Context, ip string) string {
	if pod := ce.resolvePodByIP(ctx, ip); pod != nil {
		return pod.Namespace
	}
	return ""
}

func (ce *ContextEnricher) Start(ctx context.Context) {
	if ce == nil || ce.informerCache == nil {
		return
	}
	ce.informerCache.Start(ctx)
}

func (ce *ContextEnricher) Stop() {
	if ce == nil || ce.informerCache == nil {
		return
	}
	ce.informerCache.Stop()
}

func (ce *ContextEnricher) EnrichEvent(ctx context.Context, event *events.Event) *EnrichedEvent {
	if event == nil {
		return nil
	}

	enriched := &EnrichedEvent{
		Event: event,
		KubernetesContext: &KubernetesContext{
			SourceNamespace: ce.podInfo.Namespace,
			SourceLabels:    ce.podInfo.Labels,
		},
	}

	if event.Target == "" || event.Target == "?" || event.Target == "unknown" || event.Target == "file" {
		return enriched
	}

	if isNetworkEvent(event.Type) {
		ip, port := parseTarget(event.Target)
		if ip != "" {
			ce.enrichNetworkTarget(ctx, enriched, ip, port)
		}
	}

	return enriched
}

func (ce *ContextEnricher) enrichNetworkTarget(ctx context.Context, enriched *EnrichedEvent, ip string, port int) {
	if !isPrivateIP(ip) {
		enriched.KubernetesContext.IsExternal = true
		return
	}

	enrichCtx, cancel := context.WithTimeout(ctx, config.K8sAPITimeout)
	defer cancel()

	serviceInfo := ce.serviceResolver.ResolveService(enrichCtx, ip, port)
	if serviceInfo != nil {
		enriched.KubernetesContext.ServiceName = serviceInfo.Name
		enriched.KubernetesContext.ServiceNamespace = serviceInfo.Namespace
		return
	}

	podMeta := ce.resolvePodByIP(enrichCtx, ip)
	if podMeta != nil {
		enriched.KubernetesContext.TargetPodName = podMeta.Name
		enriched.KubernetesContext.TargetNamespace = podMeta.Namespace
		enriched.KubernetesContext.TargetLabels = podMeta.Labels
	}
}

func (ce *ContextEnricher) resolvePodByIP(ctx context.Context, ip string) *PodMetadata {
	if ip == "" {
		return nil
	}

	if ce.informerCache != nil {
		if pod := ce.informerCache.GetPodByIP(ip); pod != nil {
			return pod
		}
		if ce.informerCache.PodsSynced() {
			return nil
		}
	}

	if entry, ok := ce.podCache.Load(ip); ok {
		if time.Now().Before(entry.expiresAt) {
			pod, _ := entry.data.(*PodMetadata) // nil for a cached negative result
			return pod
		}
		ce.podCache.Delete(ip)
	}

	if ce.podListForbidden.Load() {
		return nil
	}

	podMeta := ce.fetchPodByIP(ctx, ip)
	ttl := ce.cacheTTL
	if podMeta == nil && negativeCacheTTL < ttl {
		ttl = negativeCacheTTL
	}
	ce.podCache.Store(ip, &cacheEntry{
		data:      podMeta,
		expiresAt: time.Now().Add(ttl),
	})

	return podMeta
}

// fetchPodByIP is the fallback for when no synced informer answers: a
// cluster-wide LIST by status.podIP, picking the pod that owns the IP now.
func (ce *ContextEnricher) fetchPodByIP(ctx context.Context, ip string) *PodMetadata {
	if ce.clientset == nil {
		return nil
	}

	pods, err := ce.clientset.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: fmt.Sprintf("status.podIP=%s", ip),
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			ce.podListForbidden.Store(true)
		}
		return nil
	}

	candidates := make([]*corev1.Pod, 0, len(pods.Items))
	for i := range pods.Items {
		if podHasIP(&pods.Items[i], ip) {
			candidates = append(candidates, &pods.Items[i])
		}
	}
	return podMetadataFor(pickPodForIP(candidates), ip)
}

func parseTarget(target string) (string, int) {
	if target == "" {
		return "", 0
	}

	if strings.HasPrefix(target, "[") {
		idx := strings.Index(target, "]")
		if idx > 0 {
			ip := target[1:idx]
			// "[::1]:8080" carries a port after the bracket; a bare
			// "[::1]" does not, indexing past the bracket without this
			// check panicked on every portless bracketed address.
			if idx+1 < len(target) && target[idx+1] == ':' {
				var port int
				_, _ = fmt.Sscanf(target[idx+2:], "%d", &port)
				return ip, port
			}
			return ip, 0
		}
	}

	parts := strings.Split(target, ":")
	if len(parts) == 2 {
		var port int
		_, _ = fmt.Sscanf(parts[1], "%d", &port)
		return parts[0], port
	}

	return target, 0
}

func isNetworkEvent(eventType events.EventType) bool {
	return eventType == events.EventConnect ||
		eventType == events.EventConnectResult ||
		eventType == events.EventTCPSend ||
		eventType == events.EventTCPRecv ||
		eventType == events.EventUDPSend ||
		eventType == events.EventUDPRecv ||
		eventType == events.EventTCPState ||
		eventType == events.EventTCPRetrans
}

func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	return ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsPrivate()
}

func getIntEnvOrDefault(key string, defaultValue int) int {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	if i, err := strconv.Atoi(value); err == nil && i > 0 {
		return i
	}
	return defaultValue
}
