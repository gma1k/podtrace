package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runGuard(t *testing.T, context, server, allowed string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	body := "apiVersion: v1\nkind: Config\ncurrent-context: " + context + "\n" +
		"clusters: [{name: c, cluster: {server: \"" + server + "\"}}]\n" +
		"contexts: [{name: " + context + ", context: {cluster: c, user: u}}]\n" +
		"users: [{name: u, user: {}}]\n"
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	guard, err := filepath.Abs("../e2e/with-kind-context.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", guard, "echo", "RAN")
	cmd.Env = append(os.Environ(), "KUBECONFIG="+config, "PODTRACE_E2E_CONTEXT="+allowed, "TMPDIR="+dir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestE2EScriptsRunOnlyAgainstALocalKindCluster(t *testing.T) {
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Skip("kubectl not installed")
	}
	for name, tc := range map[string]struct {
		context, server, allowed string
		runs                     bool
	}{
		"kind":                       {"kind-kind", "https://127.0.0.1:35929", "", true},
		"kind over ipv6":             {"kind-kind", "https://[::1]:35929", "", true},
		"kind on every address":      {"kind-ci", "https://0.0.0.0:6443", "", true},
		"kind by localhost":          {"kind-ci", "https://localhost:6443", "", true},
		"remote named like kind":     {"kind-production", "https://production.invalid", "", false},
		"loopback-looking host name": {"kind-production", "https://127.0.0.1.invalid:443", "", false},
		"local but not kind":         {"minikube", "https://127.0.0.1:8443", "", false},
		"remote allowed by name":     {"kind-remote", "https://remote.invalid:6443", "kind-remote", true},
		"another context allowed":    {"kind-production", "https://production.invalid", "kind-remote", false},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runGuard(t, tc.context, tc.server, tc.allowed)
			if ran := err == nil && strings.Contains(out, "RAN"); ran != tc.runs {
				t.Errorf("ran = %v, want %v\n%s", ran, tc.runs, out)
			}
		})
	}
}

func TestEveryClusterScriptChecksTheContextFirst(t *testing.T) {
	scripts, err := filepath.Glob("../*.sh")
	if err != nil {
		t.Fatal(err)
	}
	if len(scripts) == 0 {
		t.Fatal("found no scripts in test/")
	}
	for _, path := range scripts {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if strings.Contains(body, "kubectl") && !strings.Contains(body, "\n\trequire_kind_context\n") {
			t.Errorf("%s runs kubectl without require_kind_context", filepath.Base(path))
		}
	}
}
