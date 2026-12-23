package kubernetes

import (
	"context"
	"fmt"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type ServiceInfo struct {
	Name      string
	Namespace string
	Port      int
}

// endpointSliceControllerName is the managed-by value of the slices the
// control plane derives from a Service's selector.
const endpointSliceControllerName = "endpointslice-controller.k8s.io"

// serviceCandidate is one Service backing an address, with what ranks it
// against the others that back the same address.
type serviceCandidate struct {
	info     ServiceInfo
	headless bool
	managed  bool
}

// preferService picks one Service when several back the same address, so
// target_service names the same Service on every lookup.
func preferService(candidate, current serviceCandidate, ownerNamespace string) bool {
	if ownerNamespace != "" {
		candidateOwned := candidate.info.Namespace == ownerNamespace
		currentOwned := current.info.Namespace == ownerNamespace
		if candidateOwned != currentOwned {
			return candidateOwned
		}
	}
	if candidate.headless != current.headless {
		return !candidate.headless
	}
	if candidate.managed != current.managed {
		return candidate.managed
	}
	if candidate.info.Namespace != current.info.Namespace {
		return candidate.info.Namespace < current.info.Namespace
	}
	return candidate.info.Name < current.info.Name
}

// pickService returns the preferred candidate. It asks for the owner's
// namespace only when the candidates span namespaces, the one case the
// owner decides.
func pickService(candidates []serviceCandidate, ownerNamespace func() string) *ServiceInfo {
	if len(candidates) == 0 {
		return nil
	}
	owner := ""
	for _, c := range candidates[1:] {
		if c.info.Namespace != candidates[0].info.Namespace {
			owner = ownerNamespace()
			break
		}
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if preferService(c, best, owner) {
			best = c
		}
	}
	return &best.info
}

type ServiceResolver struct {
	clientset     kubernetes.Interface
	cacheTTL      time.Duration
	negativeTTL   time.Duration
	informerCache *InformerCache

	ownerNamespace func(ctx context.Context, ip string) string

	mu                sync.RWMutex
	endpoints         map[string]ServiceInfo
	contested         map[string][]serviceCandidate
	endpointsExpireAt time.Time
	listedAt          time.Time
	listFailed        bool
	notFound          map[string]time.Time

	fetchMu sync.Mutex
}

// endpointsPageSize bounds one page of the cluster-wide Endpoints listing.
const endpointsPageSize = 500

func NewServiceResolver(clientset kubernetes.Interface) *ServiceResolver {
	return NewServiceResolverWithCache(clientset, nil)
}

func NewServiceResolverWithCache(clientset kubernetes.Interface, ic *InformerCache) *ServiceResolver {
	ttl := time.Duration(getIntEnvOrDefault("PODTRACE_K8S_CACHE_TTL", 300)) * time.Second
	negativeTTL := 30 * time.Second
	if negativeTTL > ttl {
		negativeTTL = ttl
	}
	return &ServiceResolver{
		clientset:     clientset,
		cacheTTL:      ttl,
		negativeTTL:   negativeTTL,
		informerCache: ic,
		notFound:      map[string]time.Time{},
	}
}

func (sr *ServiceResolver) ResolveService(ctx context.Context, ip string, port int) *ServiceInfo {
	if ip == "" || port == 0 || sr.clientset == nil {
		if sr.informerCache != nil && ip != "" {
			return sr.informerCache.GetServiceByEndpoint(ip, port)
		}
		return nil
	}

	if sr.informerCache.servicesActive() {
		return sr.informerCache.GetServiceByEndpoint(ip, port)
	}

	cacheKey := endpointKey(ip, port)
	if info, contested, ok := sr.lookupCache(cacheKey); ok {
		return sr.settle(ctx, ip, info, contested)
	}

	sr.fetchMu.Lock()
	info, contested, ok := sr.lookupCache(cacheKey)
	if !ok {
		info, contested = sr.fetchServiceByEndpoint(ctx, ip, port)
	}
	sr.fetchMu.Unlock()
	return sr.settle(ctx, ip, info, contested)
}

// settle returns the listing's choice, or, when several Services back the
// address, the one the address's owner prefers.
func (sr *ServiceResolver) settle(ctx context.Context, ip string, info *ServiceInfo, contested []serviceCandidate) *ServiceInfo {
	if len(contested) == 0 {
		return info
	}
	return pickService(contested, func() string {
		if sr.ownerNamespace == nil {
			return ""
		}
		return sr.ownerNamespace(ctx, ip)
	})
}

func endpointKey(ip string, port int) string {
	return fmt.Sprintf("%s:%d", ip, port)
}

// lookupCache returns (info, contested, true) on a live positive hit, with
// every candidate when more than one Service backs the address, (nil, nil,
// true) on a live negative hit, and (nil, nil, false) when the resolver must
// fetch.
func (sr *ServiceResolver) lookupCache(cacheKey string) (*ServiceInfo, []serviceCandidate, bool) {
	sr.mu.RLock()
	defer sr.mu.RUnlock()
	now := time.Now()
	if now.Before(sr.endpointsExpireAt) {
		if info, ok := sr.endpoints[cacheKey]; ok {
			return &info, sr.contested[cacheKey], true
		}
	}
	if until, ok := sr.notFound[cacheKey]; ok && now.Before(until) {
		return nil, nil, true
	}
	recent := !sr.listedAt.IsZero() && now.Sub(sr.listedAt) < sr.negativeTTL
	if recent && (sr.listFailed || now.Before(sr.endpointsExpireAt)) {
		return nil, nil, true
	}
	return nil, nil, false
}

// fetchServiceByEndpoint lists every Endpoints object page by page and
// replaces the positive cache with the result, so one cluster-wide listing
// serves every lookup until it expires.
func (sr *ServiceResolver) fetchServiceByEndpoint(ctx context.Context, ip string, port int) (*ServiceInfo, []serviceCandidate) {
	cacheKey := endpointKey(ip, port)
	next, contested, err := sr.listEndpoints(ctx)
	now := time.Now()

	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.listedAt = now
	sr.listFailed = err != nil
	if err == nil {
		sr.endpoints = next
		sr.contested = contested
		sr.endpointsExpireAt = now.Add(sr.cacheTTL)
	}
	for key, until := range sr.notFound {
		if !now.Before(until) {
			delete(sr.notFound, key)
		}
	}
	if err == nil {
		if info, ok := next[cacheKey]; ok {
			return &info, contested[cacheKey]
		}
	}
	if sr.notFound == nil {
		sr.notFound = map[string]time.Time{}
	}
	sr.notFound[cacheKey] = now.Add(sr.negativeTTL)
	return nil, nil
}

// listEndpoints returns each address's preferred Service, and, for the
// addresses more than one Service backs, every candidate, so a lookup can
// let the address's owner decide.
func (sr *ServiceResolver) listEndpoints(ctx context.Context) (map[string]ServiceInfo, map[string][]serviceCandidate, error) {
	out := map[string]ServiceInfo{}
	headless := map[string]bool{}
	contested := map[string][]serviceCandidate{}
	opts := metav1.ListOptions{Limit: endpointsPageSize}
	for {
		page, err := sr.clientset.CoreV1().Endpoints(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return nil, nil, err
		}
		for _, endpoint := range page.Items {
			endpointHeadless := isHeadlessService(endpoint.Labels)
			for _, subset := range endpoint.Subsets {
				for _, addr := range subset.Addresses {
					for _, epPort := range subset.Ports {
						key := endpointKey(addr.IP, int(epPort.Port))
						candidate := serviceCandidate{
							info:     ServiceInfo{Name: endpoint.Name, Namespace: endpoint.Namespace, Port: int(epPort.Port)},
							headless: endpointHeadless,
						}
						if info, seen := out[key]; seen {
							current := serviceCandidate{info: info, headless: headless[key]}
							if candidate == current {
								continue
							}
							if len(contested[key]) == 0 {
								contested[key] = []serviceCandidate{current}
							}
							contested[key] = append(contested[key], candidate)
							if !preferService(candidate, current, "") {
								continue
							}
						}
						out[key] = candidate.info
						headless[key] = candidate.headless
					}
				}
			}
		}
		if page.Continue == "" {
			return out, contested, nil
		}
		opts.Continue = page.Continue
	}
}
