package exporter

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/gma1k/podtrace/internal/config"
)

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

func validateExporterEndpoint(endpoint, defaultEndpoint string) (string, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		raw = defaultEndpoint
	}
	u, err := parseEndpointURL(raw)
	if err != nil {
		return "", fmt.Errorf("parse exporter endpoint %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("exporter endpoint scheme must be http or https, got %q", u.Scheme)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !config.ExporterAllowInsecureNonLoopback() {
		return "", fmt.Errorf(
			"refusing cleartext http to non-loopback host %q: it would leak exporter credentials on the wire; use https:// or set PODTRACE_EXPORTER_INSECURE=1",
			u.Hostname())
	}
	return u.String(), nil
}
