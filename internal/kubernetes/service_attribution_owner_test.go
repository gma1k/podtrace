package kubernetes

import (
	"context"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func managedSlice(namespace, name, service, ip string, port int32) *discoveryv1.EndpointSlice {
	es := sliceFor(namespace, name, service, false, ip, port)
	es.Labels[discoveryv1.LabelManagedBy] = endpointSliceControllerName
	return es
}

func ownerAndDecoyInformerCache(t *testing.T, withOwnerPod bool) *InformerCache {
	t.Helper()
	ic := startedInformerCache(t, fake.NewSimpleClientset())
	ic.mu.RLock()
	esInf := ic.firstEndpointSliceInformer()
	podInf := ic.firstPodInformer()
	ic.mu.RUnlock()
	for _, es := range []*discoveryv1.EndpointSlice{
		managedSlice("aaa", "decoy-1", "decoy", "10.0.0.7", 8080),
		managedSlice("shop", "api-1", "api", "10.0.0.7", 8080),
	} {
		if err := esInf.GetIndexer().Add(es); err != nil {
			t.Fatal(err)
		}
	}
	if withOwnerPod {
		if err := podInf.GetIndexer().Add(ipPod("shop", "api-0", "10.0.0.7", corev1.PodRunning, false)); err != nil {
			t.Fatal(err)
		}
	}
	return ic
}

func TestGetServiceByEndpoint_AHandWrittenSliceInAnotherNamespaceNeverWinsTheOwnersAddress(t *testing.T) {
	ic := ownerAndDecoyInformerCache(t, true)
	for _, port := range []int{8080, 0} {
		for range 50 {
			svc := ic.GetServiceByEndpoint("10.0.0.7", port)
			if svc == nil || svc.Namespace != "shop" || svc.Name != "api" {
				t.Fatalf("port %d: got %+v, want shop/api", port, svc)
			}
		}
	}
}

func TestGetServiceByEndpoint_WithoutAKnownOwnerTheTieStaysDeterministic(t *testing.T) {
	ic := ownerAndDecoyInformerCache(t, false)
	for range 50 {
		svc := ic.GetServiceByEndpoint("10.0.0.7", 8080)
		if svc == nil || svc.Namespace != "aaa" || svc.Name != "decoy" {
			t.Fatalf("got %+v, want aaa/decoy", svc)
		}
	}
}

func TestGetServiceByEndpoint_ControllerManagedSliceBeatsAHandWrittenOne(t *testing.T) {
	ic := startedInformerCache(t, fake.NewSimpleClientset())
	ic.mu.RLock()
	esInf := ic.firstEndpointSliceInformer()
	ic.mu.RUnlock()
	for _, es := range []*discoveryv1.EndpointSlice{
		sliceFor("aaa", "decoy-1", "decoy", false, "10.0.0.8", 8080),
		managedSlice("shop", "api-1", "api", "10.0.0.8", 8080),
	} {
		if err := esInf.GetIndexer().Add(es); err != nil {
			t.Fatal(err)
		}
	}
	if svc := ic.GetServiceByEndpoint("10.0.0.8", 8080); svc == nil || svc.Namespace != "shop" {
		t.Fatalf("got %+v, want shop/api", svc)
	}
}

func TestResolveService_ListingPathAsksTheOwnerOnlyWhenNamespacesDisagree(t *testing.T) {
	t.Setenv("PODTRACE_K8S_USE_INFORMERS", "false")
	cs := fake.NewSimpleClientset(
		labelledEndpoints("aaa", "decoy", false, "10.0.0.7", 8080),
		labelledEndpoints("shop", "api", false, "10.0.0.7", 8080),
		labelledEndpoints("shop", "api-headless", true, "10.0.0.7", 8080),
		labelledEndpoints("shop", "web", false, "10.0.0.9", 80),
		labelledEndpoints("shop", "web-headless", true, "10.0.0.9", 80),
		ipPod("shop", "api-0", "10.0.0.7", corev1.PodRunning, false),
		ipPod("shop", "web-0", "10.0.0.9", corev1.PodRunning, false),
	)
	var podLists int32
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&podLists, 1)
		return false, nil, nil
	})
	ce := NewContextEnricher(cs, &PodInfo{Namespace: "src"})
	for range 3 {
		svc := ce.serviceResolver.ResolveService(context.Background(), "10.0.0.7", 8080)
		if svc == nil || svc.Namespace != "shop" || svc.Name != "api" {
			t.Fatalf("got %+v, want shop/api", svc)
		}
	}
	if n := atomic.LoadInt32(&podLists); n != 1 {
		t.Fatalf("pod LISTs = %d, want 1: the owner lookup is cached", n)
	}
	if svc := ce.serviceResolver.ResolveService(context.Background(), "10.0.0.9", 80); svc == nil || svc.Name != "web" {
		t.Fatalf("got %+v, want shop/web", svc)
	}
	if n := atomic.LoadInt32(&podLists); n != 1 {
		t.Fatalf("pod LISTs = %d, want 1: Services from one namespace need no owner", n)
	}
}

func TestResolveService_ListingPathWithoutAnOwnerSourceKeepsTheListingChoice(t *testing.T) {
	cs := fake.NewSimpleClientset(
		labelledEndpoints("aaa", "decoy", false, "10.0.0.7", 8080),
		labelledEndpoints("shop", "api", false, "10.0.0.7", 8080),
	)
	svc := NewServiceResolver(cs).ResolveService(context.Background(), "10.0.0.7", 8080)
	if svc == nil || svc.Namespace != "aaa" {
		t.Fatalf("got %+v, want aaa/decoy", svc)
	}
}

func TestListEndpoints_TheSameServiceListedTwiceIsNotContested(t *testing.T) {
	endpoints := labelledEndpoints("shop", "api", false, "10.0.0.7", 8080)
	endpoints.Subsets = append(endpoints.Subsets, endpoints.Subsets[0])
	sr := NewServiceResolver(fake.NewSimpleClientset(endpoints))
	_, contested, err := sr.listEndpoints(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(contested) != 0 {
		t.Fatalf("contested = %v, want none", contested)
	}
}

func TestResolveService_ListingPathWithNoPodForTheAddressKeepsTheListingChoice(t *testing.T) {
	t.Setenv("PODTRACE_K8S_USE_INFORMERS", "false")
	cs := fake.NewSimpleClientset(
		labelledEndpoints("aaa", "external-db", false, "10.0.0.50", 5432),
		labelledEndpoints("shop", "db", false, "10.0.0.50", 5432),
	)
	ce := NewContextEnricher(cs, &PodInfo{Namespace: "src"})
	svc := ce.serviceResolver.ResolveService(context.Background(), "10.0.0.50", 5432)
	if svc == nil || svc.Namespace != "aaa" || svc.Name != "external-db" {
		t.Fatalf("got %+v, want aaa/external-db", svc)
	}
}
