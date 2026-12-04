package v1alpha1_test

import (
	"strings"
	"testing"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func otlpExporterConfig(endpoint string) podtracev1alpha1.ExporterConfigSpec {
	return podtracev1alpha1.ExporterConfigSpec{
		Type: podtracev1alpha1.ExporterTypeOTLP,
		OTLP: &podtracev1alpha1.OTLPExporter{Endpoint: endpoint},
	}
}

func TestBareIPLiteralEndpointIsTreatedAsHTTP(t *testing.T) {
	for _, endpoint := range []string{"10.0.0.1:4318", "[fd00::1]:4318", "[64:ff9b:1::808:808]:4318"} {
		if err := podtracev1alpha1.ValidateExporterConfigVariant(otlpExporterConfig(endpoint)); err != nil {
			t.Errorf("%s rejected: %v", endpoint, err)
		}
	}
}

func TestBareBlockedIPLiteralEndpointIsRefusedAsBlocked(t *testing.T) {
	for _, endpoint := range []string{"169.254.169.254:4318", "[fe80::1]:4318", "[64:ff9b:1::a9fe:a9fe]:4318"} {
		err := podtracev1alpha1.ValidateExporterConfigVariant(otlpExporterConfig(endpoint))
		if err == nil {
			t.Errorf("%s accepted", endpoint)
			continue
		}
		if !strings.Contains(err.Error(), "blocked address") {
			t.Errorf("%s rejected with %q, want the blocked address message", endpoint, err)
		}
	}
}

func TestMalformedEndpointWithSchemeStaysUnparseable(t *testing.T) {
	err := podtracev1alpha1.ValidateExporterConfigVariant(otlpExporterConfig("http://10.0.0.1:43:18"))
	if err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("got %v, want a parse error", err)
	}
}
