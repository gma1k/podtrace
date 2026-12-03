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
	a := ServiceInfo{Namespace: "a", Name: "x"}
	b := ServiceInfo{Namespace: "b", Name: "a"}
	cases := []struct {
		name                  string
		candidate, current    ServiceInfo
		candHeadless, curHead bool
		want                  bool
	}{
		{"cluster ip beats headless", b, a, false, true, true},
		{"headless loses to cluster ip", a, b, true, false, false},
		{"lower namespace wins", a, b, false, false, true},
		{"higher namespace loses", b, a, false, false, false},
		{"lower name wins in a namespace", ServiceInfo{Namespace: "a", Name: "a"}, a, false, false, true},
		{"equal does not replace", a, a, false, false, false},
	}
	for _, c := range cases {
		if got := preferService(c.candidate, c.candHeadless, c.current, c.curHead); got != c.want {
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
