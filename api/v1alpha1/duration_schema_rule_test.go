package v1alpha1_test

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

const durationRule = "self.matches('^[+]?(0|(([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$') && duration(self) >= duration('0s')"

var metav1DurationType = reflect.TypeOf(metav1.Duration{})

func loadCRDSchema(t *testing.T, file string) apiextensionsv1.JSONSchemaProps {
	t.Helper()
	path := filepath.Join("..", "..", "deploy", "charts", "podtrace", "templates", "crds", file)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "{{") {
			kept = append(kept, line)
		}
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal([]byte(strings.Join(kept, "\n")), &crd); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(crd.Spec.Versions) == 0 || crd.Spec.Versions[0].Schema == nil {
		t.Fatalf("%s has no schema", path)
	}
	return *crd.Spec.Versions[0].Schema.OpenAPIV3Schema
}

func durationPaths(t reflect.Type, prefix []string, seen map[reflect.Type]bool, out *[][]string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
			prefix = append(append([]string(nil), prefix...), "[]")
		}
		t = t.Elem()
	}
	if t == metav1DurationType {
		*out = append(*out, prefix)
		return
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	if t.PkgPath() != reflect.TypeOf(podtracev1alpha1.PodTraceSessionSpec{}).PkgPath() {
		return
	}
	seen[t] = true
	defer delete(seen, t)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		path := prefix
		if !f.Anonymous || name != "" {
			if name == "" {
				name = f.Name
			}
			path = append(append([]string(nil), prefix...), name)
		}
		durationPaths(f.Type, path, seen, out)
	}
}

func schemaAt(t *testing.T, root apiextensionsv1.JSONSchemaProps, path []string) apiextensionsv1.JSONSchemaProps {
	t.Helper()
	node := root
	for _, step := range path {
		if step == "[]" {
			switch {
			case node.Items != nil && node.Items.Schema != nil:
				node = *node.Items.Schema
			case node.AdditionalProperties != nil && node.AdditionalProperties.Schema != nil:
				node = *node.AdditionalProperties.Schema
			default:
				t.Fatalf("schema path %v: no element schema at %q", path, step)
			}
			continue
		}
		next, ok := node.Properties[step]
		if !ok {
			t.Fatalf("schema path %v: no property %q", path, step)
		}
		node = next
	}
	return node
}

func TestEveryDurationFieldCarriesTheDurationRule(t *testing.T) {
	kinds := []struct {
		file string
		spec any
	}{
		{"podtrace.io_podtracesessions.yaml", podtracev1alpha1.PodTraceSessionSpec{}},
		{"podtrace.io_podtraceschedules.yaml", podtracev1alpha1.PodTraceScheduleSpec{}},
		{"podtrace.io_tracerconfigs.yaml", podtracev1alpha1.TracerConfigSpec{}},
		{"podtrace.io_exporterconfigs.yaml", podtracev1alpha1.ExporterConfigSpec{}},
		{"podtrace.io_podtraces.yaml", podtracev1alpha1.PodTraceSpec{}},
		{"podtrace.io_applicationtraces.yaml", podtracev1alpha1.ApplicationTraceSpec{}},
	}
	total := 0
	for _, k := range kinds {
		root := loadCRDSchema(t, k.file)
		var paths [][]string
		durationPaths(reflect.TypeOf(k.spec), []string{"spec"}, map[reflect.Type]bool{}, &paths)
		for _, path := range paths {
			total++
			node := schemaAt(t, root, path)
			found := false
			for _, v := range node.XValidations {
				if v.Rule == durationRule {
					found = true
				}
			}
			if !found {
				t.Errorf("%s %s is a metav1.Duration without the duration rule; a stored value that "+
					"time.ParseDuration refuses breaks every typed LIST and WATCH of the kind",
					k.file, strings.Join(path, "."))
			}
		}
	}
	if total < 13 {
		t.Fatalf("found %d Duration fields, want at least 13; the type walk lost some", total)
	}
}

func TestDurationRuleRegexMatchesWhatGoParsesAndPrints(t *testing.T) {
	pattern := regexp.MustCompile(`^[+]?(0|(([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$`)
	if !strings.Contains(durationRule, pattern.String()) {
		t.Fatalf("test regex drifted from the rule")
	}
	for _, d := range []time.Duration{0, 1, 1500, 1500 * time.Microsecond, 90 * time.Second, 36*time.Hour + 30*time.Minute + 1, 1<<63 - 1} {
		s := metav1.Duration{Duration: d}
		raw, err := s.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Trim(string(raw), `"`)
		if !pattern.MatchString(text) {
			t.Errorf("Go prints %v as %q, which the rule refuses; the operator writes durations it decoded", d, text)
		}
	}
	for _, good := range []string{"0", "+5s", ".5s", "1.s", "1h30m", "2µs", "2μs", "3us", "4ns"} {
		if !pattern.MatchString(good) {
			t.Errorf("%q parses in Go but the rule refuses it", good)
		}
		if _, err := time.ParseDuration(good); err != nil {
			t.Errorf("%q is accepted by the rule but Go refuses it: %v", good, err)
		}
	}
	for _, bad := range []string{"", "forever", "1 day", "5", "-1s", "1d", "1h 30m", "s", ".s", "0s0"} {
		if pattern.MatchString(bad) {
			t.Errorf("rule regex accepts %q", bad)
		}
	}
}
