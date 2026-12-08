package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/gma1k/podtrace/internal/cri"
	tracerpkg "github.com/gma1k/podtrace/internal/ebpf/tracer"
)

type fakeContainerRuntime struct {
	identities map[string]cri.ContainerIdentity
	err        error
	calls      int
	closed     bool
}

func (f *fakeContainerRuntime) ContainerIdentity(_ context.Context, id string) (cri.ContainerIdentity, error) {
	f.calls++
	if f.err != nil {
		return cri.ContainerIdentity{}, f.err
	}
	identity, ok := f.identities[id]
	if !ok {
		return cri.ContainerIdentity{}, cri.ErrContainerNotFound
	}
	return identity, nil
}

func (f *fakeContainerRuntime) Close() error {
	f.closed = true
	return nil
}

func runtimeKnowing() *fakeContainerRuntime {
	return &fakeContainerRuntime{identities: map[string]cri.ContainerIdentity{
		selectedID: {Name: "app", PodNamespace: "ns", PodName: "web"},
		siblingID:  {Name: "sidecar", PodNamespace: "ns", PodName: "web"},
		debugID:    {Name: "app", PodNamespace: "ns", PodName: "other"},
	}}
}

func runtimeVerifierFixture(t *testing.T, runtime containerRuntime, getPod podGetter) (*inheritedContainerVerifier, string) {
	t.Helper()
	parent := t.TempDir()
	v := newInheritedContainerVerifier("app", staticParents{namespace: "ns", pod: "web", path: parent, parent: 7}, runtime, getPod)
	return v, parent
}

func checkDir(t *testing.T, v *inheritedContainerVerifier, parent, id string) tracerpkg.InheritedCgroupVerdict {
	t.Helper()
	child := makeChildCgroup(t, parent, "cri-containerd-"+id+".scope")
	return v.check(context.Background(), inheritedCheck{child: child, parent: 7})
}

func forbiddenPodGetter(calls *int) podGetter {
	return func(context.Context, string, string) (*corev1.Pod, error) {
		*calls++
		return nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "web", errors.New("no pods/get"))
	}
}

func TestTheRuntimeAloneDecidesARestartedContainerWithoutAPIAccess(t *testing.T) {
	v, parent := runtimeVerifierFixture(t, runtimeKnowing(), nil)
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupAdmit {
		t.Errorf("selected container: verdict %d, want admitted", got)
	}
	if got := checkDir(t, v, parent, siblingID); got != tracerpkg.InheritedCgroupRefuse {
		t.Errorf("sibling container: verdict %d, want refused", got)
	}
}

func TestARuntimeAnswerForAnotherPodIsRefused(t *testing.T) {
	v, parent := runtimeVerifierFixture(t, runtimeKnowing(), staticPod(verifierPod()))
	if got := checkDir(t, v, parent, debugID); got != tracerpkg.InheritedCgroupRefuse {
		t.Errorf("verdict %d for a container the runtime places in another pod", got)
	}
}

func TestAContainerTheRuntimeDoesNotKnowIsAskedOfThePodStatus(t *testing.T) {
	runtime := &fakeContainerRuntime{identities: map[string]cri.ContainerIdentity{}}
	v, parent := runtimeVerifierFixture(t, runtime, staticPod(verifierPod()))
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupAdmit {
		t.Errorf("verdict %d, want admitted from the pod status", got)
	}
	if got := checkDir(t, v, parent, unknownID); got != tracerpkg.InheritedCgroupUndecided {
		t.Errorf("verdict %d for a container neither source knows yet, want undecided", got)
	}
}

func TestAnUnusableRuntimeIsNotAskedAgain(t *testing.T) {
	runtime := &fakeContainerRuntime{err: cri.ErrRuntimeUnusable}
	v, parent := runtimeVerifierFixture(t, runtime, staticPod(verifierPod()))
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupAdmit {
		t.Errorf("verdict %d, want admitted from the pod status", got)
	}
	checkDir(t, v, parent, siblingID)
	if runtime.calls != 1 {
		t.Errorf("runtime asked %d times after it reported it cannot answer", runtime.calls)
	}
}

func TestATransientRuntimeFailureIsRetried(t *testing.T) {
	runtime := &fakeContainerRuntime{err: errors.New("runtime restarting")}
	v, parent := runtimeVerifierFixture(t, runtime, nil)
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupUndecided {
		t.Errorf("verdict %d, want undecided", got)
	}
	runtime.err = nil
	runtime.identities = runtimeKnowing().identities
	if got := checkDir(t, v, parent, siblingID); got != tracerpkg.InheritedCgroupRefuse || runtime.calls != 2 {
		t.Errorf("verdict %d after %d calls, want the runtime asked again", got, runtime.calls)
	}
}

func TestAForbiddenPodReadRefusesAtOnceWhenNoRuntimeCanAnswer(t *testing.T) {
	calls := 0
	v, parent := runtimeVerifierFixture(t, nil, forbiddenPodGetter(&calls))
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupRefuse {
		t.Errorf("verdict %d, want refused at once rather than after every retry", got)
	}
	if got := checkDir(t, v, parent, siblingID); got != tracerpkg.InheritedCgroupRefuse || calls != 1 {
		t.Errorf("verdict %d after %d pod reads; a forbidden read must not be repeated", got, calls)
	}
}

func TestAForbiddenPodReadLeavesTheRuntimeToDecide(t *testing.T) {
	calls := 0
	runtime := &fakeContainerRuntime{identities: map[string]cri.ContainerIdentity{}}
	v, parent := runtimeVerifierFixture(t, runtime, forbiddenPodGetter(&calls))
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupUndecided {
		t.Fatalf("verdict %d, want undecided while the runtime may still learn the container", got)
	}
	runtime.identities = runtimeKnowing().identities
	if got := checkDir(t, v, parent, siblingID); got != tracerpkg.InheritedCgroupRefuse {
		t.Errorf("verdict %d from the runtime", got)
	}
	if calls != 1 {
		t.Errorf("pod read %d times after it was forbidden", calls)
	}
}

func TestEveryLookupLostRefusesAndWarnsWithBothReasons(t *testing.T) {
	calls := 0
	runtime := &fakeContainerRuntime{err: errors.Join(cri.ErrRuntimeUnusable, errors.New("no socket"))}
	v, parent := runtimeVerifierFixture(t, runtime, forbiddenPodGetter(&calls))
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupRefuse {
		t.Errorf("verdict %d, want refused", got)
	}
	if v.runtimeErr == nil || v.apiErr == nil {
		t.Errorf("reasons not kept: runtime %v, api %v", v.runtimeErr, v.apiErr)
	}
}

func TestAPodReadFailingForAnotherReasonIsRetried(t *testing.T) {
	failing := func(context.Context, string, string) (*corev1.Pod, error) { return nil, errors.New("apiserver down") }
	v, parent := runtimeVerifierFixture(t, nil, failing)
	if got := checkDir(t, v, parent, selectedID); got != tracerpkg.InheritedCgroupUndecided {
		t.Errorf("verdict %d, want undecided", got)
	}
	if v.apiErr != nil {
		t.Error("a transient API failure disabled the API lookup")
	}
}

func TestTheVerifierLoopClosesTheRuntimeWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tracer := &filterRecordingTracer{}
	narrowRestartInheritance(ctx, tracer, "app", staticParents{parent: 7}, runtimeKnowing(), nil)
	if tracer.filter == nil {
		t.Fatal("no inheritance filter installed with only a runtime to ask")
	}
	runtime := runtimeKnowing()
	v := newInheritedContainerVerifier("app", staticParents{parent: 7}, runtime, nil)
	done := make(chan struct{})
	go func() { v.run(ctx); close(done) }()
	cancel()
	<-done
	if !runtime.closed {
		t.Error("runtime connection left open")
	}
}

func TestNodeContainerRuntimeHonoursTheCRISwitch(t *testing.T) {
	t.Setenv("PODTRACE_CRI_RESOLVE", "false")
	if nodeContainerRuntime() != nil {
		t.Error("CRI lookups switched off, but a runtime was returned")
	}
	t.Setenv("PODTRACE_CRI_RESOLVE", "true")
	if nodeContainerRuntime() == nil {
		t.Error("no runtime returned")
	}
}

func TestTheLazyRuntimeDialsOnceAndReportsADialFailureAsUnusable(t *testing.T) {
	dials := 0
	l := &lazyCRIRuntime{dial: func() (*cri.Resolver, error) {
		dials++
		return nil, errors.New("no socket")
	}}
	for range 2 {
		if _, err := l.ContainerIdentity(context.Background(), selectedID); !errors.Is(err, cri.ErrRuntimeUnusable) {
			t.Fatalf("error %v", err)
		}
	}
	if dials != 1 {
		t.Errorf("dialled %d times", dials)
	}
	if err := l.Close(); err != nil {
		t.Errorf("close without a connection: %v", err)
	}
}

type identityServer struct {
	runtimeapi.UnimplementedRuntimeServiceServer
}

func (identityServer) Version(context.Context, *runtimeapi.VersionRequest) (*runtimeapi.VersionResponse, error) {
	return &runtimeapi.VersionResponse{RuntimeName: "fake"}, nil
}

func (identityServer) ContainerStatus(context.Context, *runtimeapi.ContainerStatusRequest) (*runtimeapi.ContainerStatusResponse, error) {
	return &runtimeapi.ContainerStatusResponse{Status: &runtimeapi.ContainerStatus{
		Metadata: &runtimeapi.ContainerMetadata{Name: "app"},
		Labels:   map[string]string{"io.kubernetes.pod.namespace": "ns", "io.kubernetes.pod.name": "web"},
	}}, nil
}

func TestTheLazyRuntimeAsksARealCRIEndpoint(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "cri.sock")
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	runtimeapi.RegisterRuntimeServiceServer(srv, identityServer{})
	go srv.Serve(lis) //nolint:errcheck
	t.Cleanup(srv.Stop)

	l := &lazyCRIRuntime{dial: func() (*cri.Resolver, error) { return cri.NewResolverWithEndpoint("unix://" + socket) }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := l.ContainerIdentity(ctx, selectedID)
	if err != nil {
		t.Fatal(err)
	}
	if got != (cri.ContainerIdentity{Name: "app", PodNamespace: "ns", PodName: "web"}) {
		t.Errorf("identity %+v", got)
	}
	if err := l.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}
