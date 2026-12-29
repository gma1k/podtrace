package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const stubKubectl = `#!/bin/sh
case "$*" in
*current-context*) echo kind-test ;;
*cluster.server*) echo https://127.0.0.1:6443 ;;
*status.phase*) echo Running ;;
esac
`

func runLegacyScript(t *testing.T, script, podtrace string) (string, error) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"test/e2e", "bin", "stub"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{script, "e2e/kube-context-guard.sh"} {
		raw, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		writeScript(t, filepath.Join(root, "test", name), string(raw))
	}
	writeScript(t, filepath.Join(root, "test/setup-test-pods.sh"), "#!/bin/sh\n")
	writeScript(t, filepath.Join(root, "test/cleanup-test-pods.sh"), "#!/bin/sh\ntouch \""+root+"/cleaned\"\n")
	writeScript(t, filepath.Join(root, "bin/podtrace"), podtrace)
	writeScript(t, filepath.Join(root, "stub/kubectl"), stubKubectl)
	writeScript(t, filepath.Join(root, "stub/sudo"), "#!/bin/sh\nexec \"$@\"\n")
	writeScript(t, filepath.Join(root, "stub/sleep"), "#!/bin/sh\n")

	cmd := exec.Command("bash", filepath.Join(root, "test", script))
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "stub")+":"+os.Getenv("PATH"), "TMPDIR="+root)
	out, err := cmd.CombinedOutput()
	if _, statErr := os.Stat(filepath.Join(root, "cleaned")); statErr != nil {
		t.Errorf("%s left its test pods behind", script)
	}
	return string(out), err
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

const cpuReport = "#!/bin/sh\ncat <<'R'\nCPU Usage by Process:\n  Pod Processes:\n    PID 7 (sh):  %s CPU (0.10s / 15.00s)\nR\n"

func TestTheLegacyScriptsReportFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		script, podtrace string
		passes           bool
	}{
		"run-tests passes":           {"run-tests.sh", "#!/bin/sh\necho report\n", true},
		"run-tests all fail":         {"run-tests.sh", "#!/bin/sh\nexit 3\n", false},
		"run-tests one fails":        {"run-tests.sh", "#!/bin/sh\n[ \"$3\" = nginx-test ]\n", false},
		"cpu usage passes":           {"test-cpu-usage.sh", strings.Replace(cpuReport, "%s", "0.67%", 1), true},
		"cpu usage tiny share":       {"test-cpu-usage.sh", strings.Replace(cpuReport, "%s", "<0.01%", 1), true},
		"cpu usage impossible share": {"test-cpu-usage.sh", strings.Replace(cpuReport, "%s", "9999999.0%", 1), false},
		"cpu usage without section":  {"test-cpu-usage.sh", "#!/bin/sh\necho report\n", false},
		"cpu usage without process":  {"test-cpu-usage.sh", "#!/bin/sh\necho 'CPU Usage by Process:'\n", false},
		"cpu usage podtrace fails":   {"test-cpu-usage.sh", "#!/bin/sh\nexit 1\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := runLegacyScript(t, tc.script, tc.podtrace)
			if (err == nil) != tc.passes {
				t.Errorf("err = %v, want passes=%v\n%s", err, tc.passes, out)
			}
		})
	}
}
