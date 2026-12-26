package events

import "testing"

func TestGRPCMethodReadsThePathFromEveryProducersTarget(t *testing.T) {
	for target, want := range map[string]string{
		"POST /shop.Cart/Checkout": "/shop.Cart/Checkout",
		"/shop.Cart/Checkout":      "/shop.Cart/Checkout",
		"POST <unknown-path>":      "",
		"grpc-status 0":            "",
		"200":                      "",
		"":                         "",
	} {
		if got := (&Event{Target: target}).GRPCMethod(); got != want {
			t.Errorf("GRPCMethod of %q = %q, want %q", target, got, want)
		}
	}
}
