package cri

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type identityRuntimeServer struct {
	runtimeapi.UnimplementedRuntimeServiceServer
	status *runtimeapi.ContainerStatus
	err    error
}

func (f *identityRuntimeServer) ContainerStatus(context.Context, *runtimeapi.ContainerStatusRequest) (*runtimeapi.ContainerStatusResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &runtimeapi.ContainerStatusResponse{Status: f.status}, nil
}

func identityResolver(t *testing.T, server *identityRuntimeServer) *Resolver {
	t.Helper()
	lis := bufconn.Listen(bufSize)
	srv := grpc.NewServer()
	runtimeapi.RegisterRuntimeServiceServer(srv, server)
	go srv.Serve(lis) //nolint:errcheck
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &Resolver{endpoint: "bufnet", conn: conn, client: runtimeapi.NewRuntimeServiceClient(conn)}
}

func TestContainerIdentityReadsTheKubeletMetadataAndLabels(t *testing.T) {
	r := identityResolver(t, &identityRuntimeServer{status: &runtimeapi.ContainerStatus{
		Metadata: &runtimeapi.ContainerMetadata{Name: "app"},
		Labels: map[string]string{
			labelPodNamespace: "ns",
			labelPodName:      "web",
			labelContainer:    "ignored",
		},
	}})
	got, err := r.ContainerIdentity(context.Background(), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if got != (ContainerIdentity{Name: "app", PodNamespace: "ns", PodName: "web"}) {
		t.Errorf("identity %+v", got)
	}
}

func TestContainerIdentityFallsBackToTheContainerNameLabel(t *testing.T) {
	r := identityResolver(t, &identityRuntimeServer{status: &runtimeapi.ContainerStatus{
		Labels: map[string]string{labelContainer: "app"},
	}})
	got, err := r.ContainerIdentity(context.Background(), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "app" || got.PodNamespace != "" || got.PodName != "" {
		t.Errorf("identity %+v", got)
	}
}

func TestContainerIdentityClassifiesRuntimeErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		notFound bool
		unusable bool
	}{
		{name: "not found", err: status.Error(codes.NotFound, "gone"), notFound: true},
		{name: "unimplemented", err: status.Error(codes.Unimplemented, "no"), unusable: true},
		{name: "permission denied", err: status.Error(codes.PermissionDenied, "no"), unusable: true},
		{name: "unauthenticated", err: status.Error(codes.Unauthenticated, "no"), unusable: true},
		{name: "transient", err: status.Error(codes.Unavailable, "restarting")},
		{name: "no status", notFound: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := identityResolver(t, &identityRuntimeServer{err: c.err})
			_, err := r.ContainerIdentity(context.Background(), "abc")
			if err == nil {
				t.Fatal("no error")
			}
			if errors.Is(err, ErrContainerNotFound) != c.notFound {
				t.Errorf("not-found classification wrong: %v", err)
			}
			if errors.Is(err, ErrRuntimeUnusable) != c.unusable {
				t.Errorf("unusable classification wrong: %v", err)
			}
		})
	}
}

func TestContainerIdentityOnAnUninitialisedResolverIsUnusable(t *testing.T) {
	var r *Resolver
	if _, err := r.ContainerIdentity(context.Background(), "abc"); !errors.Is(err, ErrRuntimeUnusable) {
		t.Errorf("error %v", err)
	}
}
