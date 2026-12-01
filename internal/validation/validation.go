package validation

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	k8svalidation "k8s.io/apimachinery/pkg/util/validation"

	config "github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

var (
	containerNameRegex     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9_.]*[a-z0-9])?$`)
	maxContainerNameLength = 63
	maxExportFormatLength  = 10
	maxEventFilterLength   = 100
)

// ValidatePodName accepts what the API server accepts for a pod name: a
// DNS-1123 subdomain, so dotted static-pod names such as
// etcd-ip-10-0-1-2.ec2.internal can be traced.
func ValidatePodName(name string) error {
	if len(name) == 0 {
		return fmt.Errorf("pod name cannot be empty")
	}
	if len(name) > k8svalidation.DNS1123SubdomainMaxLength {
		return fmt.Errorf("pod name exceeds maximum length of %d characters", k8svalidation.DNS1123SubdomainMaxLength)
	}
	if errs := k8svalidation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return fmt.Errorf("pod name must match RFC 1123 subdomain format (lowercase alphanumeric, hyphens and dots)")
	}
	return nil
}

// ValidateNamespace accepts a DNS-1123 label, the form every namespace
// name takes.
func ValidateNamespace(name string) error {
	if len(name) == 0 {
		return fmt.Errorf("namespace cannot be empty")
	}
	if len(name) > k8svalidation.DNS1123LabelMaxLength {
		return fmt.Errorf("namespace exceeds maximum length of %d characters", k8svalidation.DNS1123LabelMaxLength)
	}
	if errs := k8svalidation.IsDNS1123Label(name); len(errs) > 0 {
		return fmt.Errorf("namespace must match RFC 1123 label format (lowercase alphanumeric and hyphens)")
	}
	return nil
}

func ValidateContainerName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > maxContainerNameLength {
		return fmt.Errorf("container name exceeds maximum length of %d characters", maxContainerNameLength)
	}
	if !containerNameRegex.MatchString(name) {
		return fmt.Errorf("container name must match RFC 1123 subdomain format (lowercase alphanumeric, hyphens, underscores, and dots)")
	}
	return nil
}

func ValidateExportFormat(format string) error {
	if format == "" {
		return nil
	}
	if len(format) > maxExportFormatLength {
		return fmt.Errorf("export format exceeds maximum length of %d characters", maxExportFormatLength)
	}
	format = strings.ToLower(format)
	if format != "json" && format != "csv" {
		return fmt.Errorf("export format must be 'json' or 'csv'")
	}
	return nil
}

func ValidateEventFilter(filter string) error {
	if filter == "" {
		return nil
	}
	if len(filter) > maxEventFilterLength {
		return fmt.Errorf("event filter exceeds maximum length of %d characters", maxEventFilterLength)
	}
	filters := strings.Split(strings.ToLower(filter), ",")
	for _, f := range filters {
		f = strings.TrimSpace(f)
		if f != "" && !events.IsFilterCategory(f) {
			return fmt.Errorf("invalid event filter: %s (valid: %s)", f, strings.Join(events.FilterCategories(), ", "))
		}
	}
	return nil
}

func ValidatePID(pid uint32) bool {
	return pid > 0 && pid < 4194304
}

// MaxProcessNameLength bounds a sanitized process name. NAME_MAX, the
// longest file name, so no binary's basename is cut, while a name taken from
// a process-chosen argv[0] cannot grow to the 128 KiB the kernel allows.
const MaxProcessNameLength = 255

// SanitizeProcessName keeps the printable ASCII of name, up to its first
// NUL, and at most MaxProcessNameLength bytes of it.
func SanitizeProcessName(name string) string {
	if end := strings.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	name = strings.TrimSpace(name)
	var result strings.Builder
	result.Grow(min(len(name), MaxProcessNameLength))
	for i := 0; i < len(name) && result.Len() < MaxProcessNameLength; i++ {
		if c := name[i]; c >= 32 && c < 127 && c != '%' {
			result.WriteByte(c)
		}
	}
	return strings.TrimRight(result.String(), " ")
}

var containerIDRegex = regexp.MustCompile(`^[a-f0-9]{64}$|^[a-f0-9]{12,}$`)

func ValidateContainerID(containerID string) bool {
	if len(containerID) == 0 || len(containerID) > config.MaxContainerIDLength {
		return false
	}
	if strings.Contains(containerID, "..") || strings.Contains(containerID, "/") {
		return false
	}
	return containerIDRegex.MatchString(containerID)
}

// SanitizeCSVField defuses a field a spreadsheet would run as a formula.
func SanitizeCSVField(field string) string {
	if field != "" && strings.IndexByte("=+-@\t\r", field[0]) >= 0 {
		return "'" + field
	}
	return field
}

func ValidateErrorRateThreshold(value float64) error {
	if value < 0 || value > 100 {
		return fmt.Errorf("error threshold must be between 0 and 100")
	}
	return nil
}

func ValidateRTTThreshold(value float64) error {
	if value < 0 {
		return fmt.Errorf("RTT threshold must be non-negative")
	}
	return nil
}

func ValidateFSThreshold(value float64) error {
	if value < 0 {
		return fmt.Errorf("file system threshold must be non-negative")
	}
	return nil
}

func ValidateDiagnoseDuration(duration time.Duration) error {
	if duration <= 0 {
		return fmt.Errorf("duration must be positive")
	}
	if duration > config.MaxDiagnoseDuration {
		return fmt.Errorf("duration cannot exceed %v", config.MaxDiagnoseDuration)
	}
	return nil
}

func ValidatePath(path string, basePath string) error {
	if path == "" {
		return fmt.Errorf("path cannot be empty")
	}
	cleanPath := filepath.Clean(path)
	cleanBase := filepath.Clean(basePath)
	if !pathInside(cleanPath, cleanBase) {
		return fmt.Errorf("path %s is outside base path %s", cleanPath, cleanBase)
	}
	for _, seg := range strings.Split(cleanPath, string(filepath.Separator)) {
		if seg == ".." {
			return fmt.Errorf("path contains traversal sequence")
		}
	}
	if resolved, err := filepath.EvalSymlinks(cleanPath); err == nil {
		resolvedBase := cleanBase
		if rb, err := filepath.EvalSymlinks(cleanBase); err == nil {
			resolvedBase = rb
		}
		if !pathInside(resolved, resolvedBase) {
			return fmt.Errorf("path %s resolves outside base path %s via symlink", cleanPath, resolvedBase)
		}
	}
	return nil
}

// pathInside reports whether cleanPath equals or is nested under cleanBase.
func pathInside(cleanPath, cleanBase string) bool {
	return cleanPath == cleanBase ||
		(cleanBase == string(filepath.Separator) && strings.HasPrefix(cleanPath, cleanBase)) ||
		strings.HasPrefix(cleanPath, cleanBase+string(filepath.Separator))
}

func ValidateContainerPath(path string, containerID string) error {
	if !ValidateContainerID(containerID) {
		return fmt.Errorf("invalid container ID")
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("path contains null byte")
	}
	clean := filepath.Clean(path)
	if strings.Contains(clean, "..") || strings.ContainsRune(clean, '/') {
		return fmt.Errorf("path contains invalid characters")
	}
	return nil
}
