package workloadmetrics

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func grpcResponse(server bool, target string) *events.Event {
	return &events.Event{
		Type: events.EventHTTPResp, GRPC: true, LatencyNS: 25_000_000, Target: target,
		TCPState: events.HTTPTransportH2TLS | events.HTTPRoleBits(server),
		Details:  "200\ngrpc-status: 0", HTTPMethod: "POST",
		PeerDstIP: "10.244.1.7", PeerDstPort: 8443, K8s: enriched(),
	}
}

func TestAServedGRPCCallFeedsTheRPCFamilyWithItsFullDuration(t *testing.T) {
	sink, reg := roleSink(t)
	exportRole(t, sink, grpcResponse(true, "POST /shop.Cart/Checkout"))

	rpc := gather(t, reg, semconvRPCDuration)
	if len(rpc) != 1 {
		t.Fatalf("got %d RPC series, want 1 for the call the workload served", len(rpc))
	}
	if got := labelsOf(rpc[0]); got["rpc_method"] != "shop.Cart/Checkout" || got["rpc_system_name"] != "grpc" {
		t.Errorf("RPC labels = %v", got)
	}
	if got := rpc[0].GetHistogram().GetSampleSum(); got != 0.025 {
		t.Errorf("RPC duration = %vs, want 0.025s", got)
	}
	http := gather(t, reg, semconvHTTPDuration)
	if len(http) != 1 || labelsOf(http[0])["network_protocol_name"] != "http/2" {
		t.Errorf("HTTP family = %v, want the call kept as an http/2 request", http)
	}
	l7 := gather(t, reg, roleL7Requests)
	if len(l7) != 1 || labelsOf(l7[0])["protocol"] != "grpc" {
		t.Errorf("L7 requests = %v, want one with protocol grpc", l7)
	}
}

func TestAGRPCCallTheWorkloadMadeIsOnlyAnEdge(t *testing.T) {
	sink, reg := roleSink(t)
	exportRole(t, sink, grpcResponse(false, "POST /shop.Cart/Checkout"))

	got := countRoleSeries(t, reg)
	if got.rpcServer != 0 || got.httpServer != 0 || got.l7Requests != 0 || got.edgeRequests != 1 {
		t.Errorf("caller's gRPC call recorded as %+v, want only an edge", got)
	}
}

func TestAServedGRPCCallWithoutAPathIsOther(t *testing.T) {
	sink, reg := roleSink(t)
	exportRole(t, sink, grpcResponse(true, "POST <unknown-path>"))

	rpc := gather(t, reg, semconvRPCDuration)
	if len(rpc) != 1 || labelsOf(rpc[0])["rpc_method"] != "_OTHER" {
		t.Errorf("RPC series = %v, want rpc_method _OTHER", rpc)
	}
}

func TestAGRPCCallWithoutARecoveredMethodIsAPost(t *testing.T) {
	sink, reg := roleSink(t)
	e := grpcResponse(true, "/shop.Cart/Checkout")
	e.HTTPMethod = ""
	exportRole(t, sink, e)

	http := gather(t, reg, semconvHTTPDuration)
	if len(http) != 1 || labelsOf(http[0])["http_request_method"] != "POST" {
		t.Errorf("HTTP series = %v, want method POST", http)
	}
}

func TestAPlainHTTP2RequestIsNotAnRPC(t *testing.T) {
	sink, reg := roleSink(t)
	e := grpcResponse(true, "GET /cart")
	e.GRPC, e.Details = false, "200"
	exportRole(t, sink, e)

	if got := countRoleSeries(t, reg); got.rpcServer != 0 || got.httpServer != 1 {
		t.Errorf("plain HTTP/2 request recorded as %+v", got)
	}
	if got := labelsOf(gather(t, reg, roleL7Requests)[0])["protocol"]; got != "http2" {
		t.Errorf("protocol = %q, want http2", got)
	}
}
