package docs

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

const repoRoot = "../.."

func readRepoFile(t *testing.T, path string) string {
	t.Helper()
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func repoFiles(t *testing.T, extensions []string, dirs ...string) []string {
	t.Helper()
	var found []string
	for _, dir := range dirs {
		err := fs.WalkDir(os.DirFS(repoRoot), dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && slices.Contains(extensions, filepath.Ext(path)) {
				found = append(found, path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) == 0 {
		t.Fatalf("no %v files under %v", extensions, dirs)
	}
	return found
}

func userDocs(t *testing.T) []string {
	return append(repoFiles(t, []string{".md", ".yaml"}, "docs", "examples", "deploy/charts/podtrace"), "README.md")
}

var (
	pinnedChart   = regexp.MustCompile(`charts/podtrace[^\n]*--version[= ]+["']?v?[0-9]`)
	bareChartRef  = regexp.MustCompile(`helm (?:install|upgrade|show|pull|template)[^\n]*[ "']ghcr\.io/`)
	releaseMarker = "x-release-please-version"
	version       = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)
	yamlBlock     = regexp.MustCompile("(?s)```yaml\n(.*?)```")
	reportKey     = regexp.MustCompile(`\.data\.report\\\.txt`)
)

func TestNoInstallCommandPinsAnOldChart(t *testing.T) {
	for _, path := range userDocs(t) {
		body := strings.ReplaceAll(readRepoFile(t, path), "\\\n", " ")
		if m := pinnedChart.FindString(body); m != "" {
			t.Errorf("%s: %q goes stale at the next release and installs an old operator", path, m)
		}
		if m := bareChartRef.FindString(body); m != "" {
			t.Errorf("%s: %q lacks oci://, so Helm looks for a repository named ghcr.io", path, m)
		}
	}
}

func TestEveryReleaseMarkerIsOnALineReleasePleaseUpdates(t *testing.T) {
	var config struct {
		Packages map[string]struct {
			ExtraFiles []struct {
				Type string `json:"type"`
				Path string `json:"path"`
			} `json:"extra-files"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, "release-please-config.json")), &config); err != nil {
		t.Fatal(err)
	}
	updated := map[string]bool{}
	for _, f := range config.Packages["."].ExtraFiles {
		if f.Type == "generic" {
			updated[f.Path] = true
		}
	}
	markers := 0
	for _, path := range userDocs(t) {
		for n, line := range strings.Split(readRepoFile(t, path), "\n") {
			if !strings.Contains(line, releaseMarker) {
				continue
			}
			markers++
			if !version.MatchString(line) {
				t.Errorf("%s:%d: the marker is on a line without a version; release-please rewrites only the marked line", path, n+1)
			}
			if !updated[path] {
				t.Errorf("%s:%d: carries a marker but is not in release-please's extra-files", path, n+1)
			}
		}
	}
	if markers == 0 {
		t.Fatal("found no release markers")
	}
}

func podsIn(t *testing.T, path string) []corev1.PodSpec {
	t.Helper()
	var pods []corev1.PodSpec
	for _, block := range yamlBlock.FindAllStringSubmatch(readRepoFile(t, path), -1) {
		for _, doc := range regexp.MustCompile(`(?m)^---$`).Split(block[1], -1) {
			var kind struct {
				Kind string `json:"kind"`
			}
			if yaml.Unmarshal([]byte(doc), &kind) != nil {
				continue
			}
			switch kind.Kind {
			case "Pod":
				var pod corev1.Pod
				if err := yaml.UnmarshalStrict([]byte(doc), &pod); err != nil {
					t.Errorf("%s: Pod example does not decode: %v", path, err)
				}
				pods = append(pods, pod.Spec)
			case "DaemonSet":
				var ds appsv1.DaemonSet
				if err := yaml.UnmarshalStrict([]byte(doc), &ds); err != nil {
					t.Errorf("%s: DaemonSet example does not decode: %v", path, err)
				}
				if ds.Spec.Selector == nil {
					t.Errorf("%s: DaemonSet example has no selector, so the API server refuses it", path)
				}
				pods = append(pods, ds.Spec.Template.Spec)
			}
		}
	}
	return pods
}

func TestPodExamplesAskForNoMoreThanTheAgentAndCanStart(t *testing.T) {
	examples := 0
	for _, path := range repoFiles(t, []string{".md"}, "docs") {
		for _, pod := range podsIn(t, path) {
			for _, c := range pod.Containers {
				if !strings.Contains(c.Image, "podtrace") {
					continue
				}
				examples++
				sc := c.SecurityContext
				if pod.HostNetwork {
					t.Errorf("%s: hostNetwork, which podtrace does not use", path)
				}
				if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 0 {
					t.Errorf("%s: no runAsUser: 0; the image runs as non-root, where added capabilities have no effect", path)
				}
				if sc != nil && sc.Privileged != nil && *sc.Privileged {
					t.Errorf("%s: privileged: true", path)
				}
				if len(c.Command) != 0 {
					t.Errorf("%s: command %v; the image has no shell", path, c.Command)
				}
				if strings.HasSuffix(c.Image, ":latest") || !strings.Contains(c.Image, ":") {
					t.Errorf("%s: image %s floats", path, c.Image)
				}
				for _, m := range c.VolumeMounts {
					if m.MountPath == "/proc" {
						t.Errorf("%s: mounts over /proc, which the container runtime refuses", path)
					}
				}
			}
		}
	}
	if examples == 0 {
		t.Fatal("found no podtrace pod example")
	}
}

func TestReportExamplesReadTheKeySessionsWrite(t *testing.T) {
	for _, path := range userDocs(t) {
		if reportKey.MatchString(readRepoFile(t, path)) {
			t.Errorf("%s: reads .data.report.txt; a session writes report-<node>.txt", path)
		}
	}
}
