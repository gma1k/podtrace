package v1alpha1

import (
	"fmt"
	"net/url"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/gma1k/podtrace/internal/netguard/blocklist"
)

// ValidatePodRef checks that a podRef names a real pod: the name a DNS-1123
// subdomain and the namespace, when set, a DNS-1123 label. The CRD schema
// does not enforce this shape, because tightening a served v1alpha1 schema
// would reject objects already stored; the admission webhook rejects a bad
// ref, and the operator skips one and reports it on the session's
// Reconciled condition, since a name carrying a ',' or '/' would otherwise
// be split into extra targets downstream.
func ValidatePodRef(ref PodRef) error {
	if errs := validation.IsDNS1123Subdomain(ref.Name); len(errs) > 0 {
		return fmt.Errorf("podRef name %q: %s", ref.Name, strings.Join(errs, "; "))
	}
	if ref.Namespace != "" {
		if errs := validation.IsDNS1123Label(ref.Namespace); len(errs) > 0 {
			return fmt.Errorf("podRef namespace %q: %s", ref.Namespace, strings.Join(errs, "; "))
		}
	}
	return nil
}

// ValidatePodRefs applies ValidatePodRef to every entry of a podRefs list.
func ValidatePodRefs(field string, refs []PodRef) error {
	for i, ref := range refs {
		if err := ValidatePodRef(ref); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

// ValidateObjectStoreReference is the admission-time check for
// spec.reportRef.objectStore.
func ValidateObjectStoreReference(ref *ObjectStoreReference) error {
	if ref == nil {
		return nil
	}
	if ref.URI == "" {
		return fmt.Errorf("spec.reportRef.objectStore.uri is required")
	}
	if err := validateObjectStoreURI(ref.URI); err != nil {
		return fmt.Errorf("spec.reportRef.objectStore.uri: %w", err)
	}
	return nil
}

// validateObjectStoreURI enforces the supported URI shapes.
func validateObjectStoreURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%q must include scheme and host", raw)
	}
	switch u.Scheme {
	case "s3", "gs":
	case "azblob":
		path := strings.TrimPrefix(u.Path, "/")
		if path == "" || strings.HasPrefix(path, "/") {
			return fmt.Errorf("azblob URI %q must include a container after the account", raw)
		}
	default:
		return fmt.Errorf("unsupported URI scheme %q (want s3, gs, or azblob)", u.Scheme)
	}
	return nil
}

// ValidateExporterConfigVariant enforces that the typed field matching
// spec.type is populated, and only that one.
func ValidateExporterConfigVariant(spec ExporterConfigSpec) error {
	present := map[ExporterType]bool{
		ExporterTypeOTLP:    spec.OTLP != nil,
		ExporterTypeJaeger:  spec.Jaeger != nil,
		ExporterTypeZipkin:  spec.Zipkin != nil,
		ExporterTypeSplunk:  spec.Splunk != nil,
		ExporterTypeDataDog: spec.DataDog != nil,
	}

	var populated []ExporterType
	for t, ok := range present {
		if ok {
			populated = append(populated, t)
		}
	}
	if len(populated) == 0 {
		return fmt.Errorf("spec.%s must be set when spec.type is %q", spec.Type, spec.Type)
	}
	if len(populated) > 1 {
		return fmt.Errorf("only one of spec.otlp/jaeger/zipkin/splunk/datadog may be set")
	}
	if populated[0] != spec.Type {
		return fmt.Errorf("spec.type %q does not match populated field spec.%s", spec.Type, populated[0])
	}
	if spec.Type == ExporterTypeOTLP && spec.OTLP != nil {
		secretHeaders := 0
		for _, h := range spec.OTLP.Headers {
			if h.ValueFrom != nil {
				secretHeaders++
			}
		}
		if secretHeaders > 1 {
			return fmt.Errorf("at most one headers[].valueFrom is supported (the bundle carries a single credential); move additional secret-backed headers into spec.otlp.headersFromSecret")
		}
		if m := spec.OTLP.Metrics; m != nil && m.Interval != nil && m.Interval.Duration < 0 {
			return fmt.Errorf("spec.otlp.metrics.interval %v must not be negative", m.Interval.Duration)
		}
		if spec.OTLP.Protocol == OTLPProtocolGRPC {
			if err := validateGRPCEndpoint(spec.OTLP.Endpoint); err != nil {
				return err
			}
		}
	}
	if err := validateExporterEndpoint(spec); err != nil {
		return err
	}
	return nil
}

// validateGRPCEndpoint refuses a URL path on an OTLP/gRPC endpoint. gRPC
// dials host:port and has no path, so a path almost always means an
// OTLP/HTTP URL (".../v1/traces", port 4318) was paired with protocol: grpc,
// and every export would fail.
func validateGRPCEndpoint(raw string) error {
	if !strings.Contains(raw, "://") {
		if strings.Contains(raw, "/") {
			return fmt.Errorf("spec.otlp.endpoint %q: protocol grpc takes host:port without a URL path", raw)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("spec.otlp.endpoint: parse %q: %w", raw, err)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("spec.otlp.endpoint %q: protocol grpc takes host:port without a URL path (got %q); use protocol http for an OTLP/HTTP URL", raw, u.Path)
	}
	return nil
}

// validateExporterEndpoint enforces the endpoint scheme allowlist on the
// populated exporter variant.
func validateExporterEndpoint(spec ExporterConfigSpec) error {
	switch {
	case spec.OTLP != nil:
		return validateEndpointScheme("spec.otlp.endpoint", spec.OTLP.Endpoint)
	case spec.Jaeger != nil:
		return validateEndpointScheme("spec.jaeger.endpoint", spec.Jaeger.Endpoint)
	case spec.Zipkin != nil:
		return validateEndpointScheme("spec.zipkin.endpoint", spec.Zipkin.Endpoint)
	case spec.Splunk != nil:
		return validateEndpointScheme("spec.splunk.endpoint", spec.Splunk.Endpoint)
	case spec.DataDog != nil:
		return validateEndpointScheme("spec.datadog.endpoint", spec.DataDog.Endpoint)
	}
	return nil
}

// validateEndpointScheme mirrors the exporter constructors' normalization:
// a bare host:port is treated as http:// (allowed); an explicit scheme must
// be http or https.
func validateEndpointScheme(field, endpoint string) error {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return nil
	}
	u, err := parseEndpointURL(raw)
	if err != nil {
		return fmt.Errorf("%s: parse %q: %w", field, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s: endpoint scheme must be http or https, got %q", field, u.Scheme)
	}
	if blockedEndpointHost(u.Hostname()) {
		return fmt.Errorf("%s: endpoint host %q is a blocked address (link-local/metadata)", field, u.Hostname())
	}
	return nil
}

// parseEndpointURL parses an endpoint, reading one without a scheme and host
// as http://. A bare IP literal such as "10.0.0.1:4318" or "[fd00::1]:4318"
// does not parse as a URL at all, so when no scheme was written that error
// also falls back to http://; a malformed URL with a scheme stays an error.
func parseEndpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil && strings.Contains(raw, "://") {
		return nil, err
	}
	if err == nil && u.Scheme != "" && u.Host != "" {
		return u, nil
	}
	return url.Parse("http://" + raw)
}

// blockedEndpointHost reports whether host is an address an exporter must
// never reach. It is the same blocklist the runtime egress guard dials
// through, so an endpoint admission accepts is never one every export is
// then refused for.
func blockedEndpointHost(host string) bool {
	return blocklist.IsBlockedHost(host)
}
