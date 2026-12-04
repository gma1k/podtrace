package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/netguard"
)

func TestTheStatusOfAnUnresolvableProxiedTargetNamesTheOptOut(t *testing.T) {
	t.Setenv(config.EnvEgressHTTPProxy, "http://127.0.0.1:1")
	host := "collector.observability-platform.corp.invalid"
	_, err := netguard.HardenedClient(5*time.Second).Post("http://"+host+":4318/v1/traces", "application/x-protobuf", nil)
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("POST = %v, want the unresolvable target refused", err)
	}
	status := fmt.Errorf("otlp exporter is not delivering spans to the backend (288 failed batches, failing for 19s): traces export: %w", err)
	if got := deliveryErrorText(status); !strings.Contains(got, "resolveTargetsAtProxy lets the proxy resolve it") {
		t.Fatalf("the status line loses the opt-out hint: %q", got)
	}
}
