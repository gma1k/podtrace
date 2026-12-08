package workflows

import (
	"fmt"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type genericStep struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Uses string         `json:"uses"`
	With map[string]any `json:"with"`
	Run  string         `json:"run"`
}

type genericJob struct {
	Environment any           `json:"environment"`
	Steps       []genericStep `json:"steps"`
}

type genericWorkflow struct {
	Jobs map[string]genericJob `json:"jobs"`
}

var releasePATs = []string{"secrets.RELEASE_PLEASE_PAT", "secrets.OPERATORHUB_PAT"}

func readGenericWorkflow(t *testing.T, name string) (genericWorkflow, map[string]string) {
	t.Helper()
	raw := readRepoFile(t, ".github/workflows/"+name)
	var w genericWorkflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	var loose struct {
		Jobs map[string]any `json:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &loose); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	texts := make(map[string]string, len(loose.Jobs))
	for jobName, body := range loose.Jobs {
		rendered, err := yaml.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		texts[jobName] = string(rendered)
	}
	return w, texts
}

func environmentName(env any) string {
	switch v := env.(type) {
	case string:
		return v
	case map[string]any:
		return fmt.Sprint(v["name"])
	}
	return ""
}

func TestReleasePATsAreOnlyReachableThroughTheReleaseEnvironment(t *testing.T) {
	for _, name := range []string{"release.yml", "release-please.yml", "release-bump.yml"} {
		w, texts := readGenericWorkflow(t, name)
		used := false
		for jobName, j := range w.Jobs {
			for _, pat := range releasePATs {
				if !strings.Contains(texts[jobName], pat) {
					continue
				}
				used = true
				if got := environmentName(j.Environment); got != "release" {
					t.Errorf("%s job %s reads %s but its environment is %q, not release", name, jobName, pat, got)
				}
			}
		}
		if !used {
			t.Errorf("%s no longer reads a release PAT; update this test", name)
		}
	}
}

func TestPATCheckoutsDoNotPersistTheToken(t *testing.T) {
	for _, name := range []string{"release-please.yml", "release-bump.yml"} {
		w, _ := readGenericWorkflow(t, name)
		for jobName, j := range w.Jobs {
			pushes := false
			for _, s := range j.Steps {
				if strings.Contains(s.Run, "git push") {
					pushes = true
					if !strings.Contains(s.Run, "gh auth setup-git") {
						t.Errorf("%s job %s step %q pushes without gh auth setup-git", name, jobName, s.Name)
					}
				}
			}
			for _, s := range j.Steps {
				if !strings.HasPrefix(s.Uses, "actions/checkout@") {
					continue
				}
				if fmt.Sprint(s.With["persist-credentials"]) != "false" {
					t.Errorf("%s job %s checks out with persisted credentials", name, jobName)
				}
			}
			if !pushes {
				t.Errorf("%s job %s no longer pushes; update this test", name, jobName)
			}
		}
	}
}

func TestReleaseImageBuildUsesNoSharedCache(t *testing.T) {
	w, _ := readGenericWorkflow(t, "release.yml")
	var build *genericStep
	for i := range w.Jobs["image"].Steps {
		if w.Jobs["image"].Steps[i].ID == "build" {
			build = &w.Jobs["image"].Steps[i]
		}
	}
	if build == nil {
		t.Fatal("release.yml image job has no step with id build")
		return
	}
	for _, key := range []string{"cache-from", "cache-to"} {
		if v, ok := build.With[key]; ok {
			t.Errorf("release image build sets %s=%v; a cache entry another ref wrote would land in a signed image", key, v)
		}
	}
	if build.With["no-cache"] != true {
		t.Errorf("release image build must set no-cache: true, got %v", build.With["no-cache"])
	}
}
