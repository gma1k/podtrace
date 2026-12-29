package workflows

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	lockedRequirement = regexp.MustCompile(`(?m)^[A-Za-z0-9._\[\]-]+==[^\s\\]+.*(?:\n    --hash=sha256:[a-f0-9]{64}.*)*`)
	lockFile          = regexp.MustCompile(`-r (\.github/\S+\.txt)`)
)

func workflowNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir("../../.github/workflows")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWorkflowsInstallPythonToolsOnlyFromHashedLocks(t *testing.T) {
	locks := map[string]bool{}
	for _, name := range workflowNames(t) {
		for jobName, j := range readWorkflow(t, name).Jobs {
			for _, s := range j.Steps {
				command := strings.ReplaceAll(s.Run, "\\\n", " ")
				for _, line := range strings.Split(command, "\n") {
					if strings.Contains(line, "pipx install") {
						t.Errorf("%s job %s: %q installs without checking hashes", name, jobName, line)
					}
					if !regexp.MustCompile(`\bpip3?"? install\b`).MatchString(line) {
						continue
					}
					m := lockFile.FindStringSubmatch(line)
					if m == nil || !strings.Contains(line, "--require-hashes") {
						t.Errorf("%s job %s: %q must install a lock file with --require-hashes", name, jobName, line)
						continue
					}
					locks[m[1]] = true
				}
			}
		}
	}
	for _, want := range []string{".github/python-tools/zizmor.txt", ".github/python-tools/semgrep.txt", ".github/requirements-bashate.txt"} {
		if !locks[want] {
			t.Errorf("no workflow installs %s; found %v", want, locks)
		}
	}
	for lock := range locks {
		requirements := lockedRequirement.FindAllString(string(readRepoFile(t, lock)), -1)
		if len(requirements) == 0 {
			t.Errorf("%s pins nothing", lock)
		}
		for _, r := range requirements {
			if !strings.Contains(r, "--hash=sha256:") {
				t.Errorf("%s: %q has no hash", lock, strings.SplitN(r, "\n", 2)[0])
			}
		}
	}
}

func TestRenovateRegeneratesThePythonToolLocks(t *testing.T) {
	var cfg struct {
		PipCompile struct {
			ManagerFilePatterns []string `json:"managerFilePatterns"`
		} `json:"pip-compile"`
	}
	if err := json.Unmarshal(readRepoFile(t, ".github/renovate.json"), &cfg); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"zizmor", "semgrep"} {
		base := ".github/python-tools/" + tool
		matched := false
		for _, p := range cfg.PipCompile.ManagerFilePatterns {
			matched = matched || regexp.MustCompile(strings.Trim(p, "/")).MatchString(base+".txt")
		}
		if !matched {
			t.Errorf("no pip-compile managerFilePattern reads %s.txt", base)
		}
		lock := string(readRepoFile(t, base+".txt"))
		header := "#    uv pip compile --universal --generate-hashes --python-version=3.12 --output-file=" + base + ".txt " + base + ".in\n"
		if !strings.Contains(lock, header) {
			t.Errorf("%s.txt does not record the command Renovate reruns", base)
		}
		pin := strings.TrimSpace(string(readRepoFile(t, base+".in")))
		if !strings.Contains(lock, "\n"+pin+" ") {
			t.Errorf("%s.txt does not lock %s", base, pin)
		}
	}
}
