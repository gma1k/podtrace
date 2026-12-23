package kubernetes

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func sliceFor(namespace, name, service string, headless bool, ip string, port int32) *discoveryv1.EndpointSlice {
	labels := map[string]string{}
	if service != "" {
		labels[discoveryv1.LabelServiceName] = service
	}
	if headless {
		labels[corev1.IsHeadlessService] = ""
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
		Ports:      []discoveryv1.EndpointPort{{Port: &port}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{ip}}},
	}
}

func TestGetServiceByEndpoint_SharedAddressAlwaysNamesTheSameService(t *testing.T) {
	ic := startedInformerCache(t, fake.NewSimpleClientset())
	ic.mu.RLock()
	esInf := ic.firstEndpointSliceInformer()
	ic.mu.RUnlock()
	if esInf == nil {
		t.Fatal("endpointslice informer not initialized")
	}
	for _, es := range []*discoveryv1.EndpointSlice{
		sliceFor("shop", "api-headless-abc", "api-headless", true, "10.0.0.7", 8080),
		sliceFor("shop", "api-xyz", "api", false, "10.0.0.7", 8080),
		sliceFor("shop", "api-canary-xyz", "api-canary", false, "10.0.0.7", 8080),
		sliceFor("shop", "orphan", "", false, "10.0.0.7", 8080),
	} {
		if err := esInf.GetIndexer().Add(es); err != nil {
			t.Fatalf("add %s: %v", es.Name, err)
		}
	}

	seen := map[string]int{}
	for range 200 {
		svc := ic.GetServiceByEndpoint("10.0.0.7", 8080)
		if svc == nil {
			t.Fatal("no service for a backed address")
		}
		seen[svc.Namespace+"/"+svc.Name]++
	}
	if len(seen) != 1 || seen["shop/api"] != 200 {
		t.Errorf("lookups named %v, want shop/api every time", seen)
	}

	byIP := ic.GetServiceByEndpoint("10.0.0.7", 0)
	if byIP == nil || byIP.Name != "api" {
		t.Errorf("address-only lookup named %+v, want api", byIP)
	}
}

func TestGetServiceByEndpoint_HeadlessOnlyAndUnlabelledSlices(t *testing.T) {
	ic := startedInformerCache(t, fake.NewSimpleClientset())
	ic.mu.RLock()
	esInf := ic.firstEndpointSliceInformer()
	ic.mu.RUnlock()
	if esInf == nil {
		t.Fatal("endpointslice informer not initialized")
	}
	for _, es := range []*discoveryv1.EndpointSlice{
		sliceFor("zeta", "db-1", "db", true, "10.0.0.9", 5432),
		sliceFor("alpha", "db-2", "db", true, "10.0.0.9", 5432),
		sliceFor("alpha", "unlabelled", "", false, "10.0.0.9", 5432),
	} {
		if err := esInf.GetIndexer().Add(es); err != nil {
			t.Fatalf("add %s: %v", es.Name, err)
		}
	}
	for range 50 {
		svc := ic.GetServiceByEndpoint("10.0.0.9", 5432)
		if svc == nil || svc.Namespace != "alpha" || svc.Name != "db" {
			t.Fatalf("got %+v, want alpha/db", svc)
		}
	}
}

func TestPreferService_Ordering(t *testing.T) {
	plain := func(namespace, name string) serviceCandidate {
		return serviceCandidate{info: ServiceInfo{Namespace: namespace, Name: name}}
	}
	headless := func(namespace, name string) serviceCandidate {
		c := plain(namespace, name)
		c.headless = true
		return c
	}
	managed := func(namespace, name string) serviceCandidate {
		c := plain(namespace, name)
		c.managed = true
		return c
	}
	managedHeadless := func(namespace, name string) serviceCandidate {
		c := headless(namespace, name)
		c.managed = true
		return c
	}
	cases := []struct {
		name               string
		candidate, current serviceCandidate
		owner              string
		want               bool
	}{
		{"cluster ip beats headless", plain("b", "a"), headless("a", "x"), "", true},
		{"headless loses to cluster ip", headless("a", "x"), plain("b", "a"), "", false},
		{"controller managed beats hand written", managed("b", "a"), plain("a", "x"), "", true},
		{"hand written loses to controller managed", plain("a", "x"), managed("b", "a"), "", false},
		{"cluster ip outranks controller managed", plain("b", "a"), managedHeadless("a", "x"), "", true},
		{"lower namespace wins", plain("a", "x"), plain("b", "a"), "", true},
		{"higher namespace loses", plain("b", "a"), plain("a", "x"), "", false},
		{"lower name wins in a namespace", plain("a", "a"), plain("a", "x"), "", true},
		{"equal does not replace", plain("a", "x"), plain("a", "x"), "", false},
		{"owner namespace beats a lower namespace", plain("shop", "api"), plain("aaa", "decoy"), "shop", true},
		{"lower namespace loses to the owner namespace", plain("aaa", "decoy"), plain("shop", "api"), "shop", false},
		{"owner namespace beats a managed cluster ip", headless("shop", "api"), managed("aaa", "decoy"), "shop", true},
		{"owner unknown to both falls through", plain("a", "x"), plain("b", "a"), "zzz", true},
	}
	for _, c := range cases {
		if got := preferService(c.candidate, c.current, c.owner); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func labelledEndpoints(namespace, name string, headless bool, ip string, port int32) *corev1.Endpoints { //nolint:staticcheck // the non-informer resolver lists Endpoints
	labels := map[string]string{}
	if headless {
		labels[corev1.IsHeadlessService] = ""
	}
	return &corev1.Endpoints{ //nolint:staticcheck // the non-informer resolver lists Endpoints
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
		Subsets: []corev1.EndpointSubset{{ //nolint:staticcheck // the non-informer resolver lists Endpoints
			Addresses: []corev1.EndpointAddress{{IP: ip}},
			Ports:     []corev1.EndpointPort{{Port: port}}, //nolint:staticcheck // the non-informer resolver lists Endpoints
		}},
	}
}

func TestResolveService_ListingPathAgreesWithInformerChoice(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		labelledEndpoints("shop", "api-headless", true, "10.0.0.7", 8080),
		labelledEndpoints("shop", "api", false, "10.0.0.7", 8080),
		labelledEndpoints("aaa", "legacy-headless", true, "10.0.0.7", 8080),
	)
	resolver := NewServiceResolver(clientset)
	svc := resolver.ResolveService(context.Background(), "10.0.0.7", 8080)
	if svc == nil || svc.Namespace != "shop" || svc.Name != "api" {
		t.Fatalf("got %+v, want shop/api", svc)
	}
}

func TestServiceForANilEndpointSliceIsNil(t *testing.T) {
	if svc := serviceForEndpointSlice(nil, 80); svc != nil {
		t.Fatalf("got %+v", svc)
	}
}
