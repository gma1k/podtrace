package ebpf

import (
	"strings"
	"testing"
)

func TestTheGRPCMethodProbeReportsTheCaller(t *testing.T) {
	body := functionBody(t, bpfSource(t, "network.c"), "tcp_sendmsg_return")
	_, grpc, found := strings.Cut(body, "EVENT_GRPC_METHOD")
	if !found {
		t.Fatal("tcp_sendmsg_return no longer emits EVENT_GRPC_METHOD")
	}
	if !strings.Contains(grpc, "eg->tcp_state  = HTTP_ROLE_KNOWN;") {
		t.Fatal("the gRPC method event must carry the client role; without it the caller's send is counted as a call it served")
	}
}
