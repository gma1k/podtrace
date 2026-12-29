package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const pinnedImage = `[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[a-f0-9]{64}$`

func TestReleaseImageJobRunsOnlyPinnedBuildImages(t *testing.T) {
	w, _ := readGenericWorkflow(t, "release.yml")
	var buildx, build int
	for _, s := range w.Jobs["image"].Steps {
		switch {
		case strings.HasPrefix(s.Uses, "docker/setup-qemu-action@"):
			t.Error("the image job runs setup-qemu-action, a privileged container the Dockerfile does not need")
		case strings.HasPrefix(s.Uses, "docker/setup-buildx-action@"):
			buildx++
			options, _ := s.With["driver-opts"].(string)
			if !regexp.MustCompile(`^image=` + pinnedImage).MatchString(options) {
				t.Errorf("setup-buildx-action driver-opts %q does not pin the BuildKit image by digest", options)
			}
		case strings.HasPrefix(s.Uses, "docker/build-push-action@"):
			build++
			sbom, _ := s.With["sbom"].(string)
			if !regexp.MustCompile(`^generator=` + pinnedImage).MatchString(sbom) {
				t.Errorf("build-push-action sbom %q does not pin the scanner image by digest", s.With["sbom"])
			}
		}
	}
	if buildx != 1 || build != 1 {
		t.Errorf("found %d buildx and %d build steps, want one of each", buildx, build)
	}
}

func TestTheRuntimeStageRunsNothingForAnotherArchitecture(t *testing.T) {
	stages := regexp.MustCompile(`(?m)^FROM `).Split(string(readRepoFile(t, "Dockerfile")), -1)[1:]
	for _, stage := range stages {
		header := strings.SplitN(stage, "\n", 2)[0]
		if strings.HasPrefix(header, "--platform=$BUILDPLATFORM ") {
			continue
		}
		if regexp.MustCompile(`(?m)^RUN\b`).MatchString(stage) {
			t.Errorf("stage %q runs a command on the target platform; the release job has no emulation for it", header)
		}
	}
}

func runDigestVerification(t *testing.T, cosignStatus string) ([]string, error) {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CALLS\"\nexit " + cosignStatus + "\n"
	if err := os.WriteFile(filepath.Join(dir, "cosign"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	s := findStep(t, readWorkflow(t, "release.yml").Jobs["olm-bundle"], "Verify the release signed this digest")
	cmd := exec.Command("bash", "-c", s.Run)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+calls,
		"GITHUB_REPOSITORY=gma1k/podtrace", "VERSION=v1.2.3", "IMAGE=ghcr.io/gma1k/podtrace", "DIGEST=sha256:abc")
	runErr := cmd.Run()
	raw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n"), runErr
}

func TestTheOLMDigestMustBeSignedFromItsOwnVersionTag(t *testing.T) {
	args, err := runDigestVerification(t, "0")
	if err != nil {
		t.Fatalf("a verified digest was refused: %v", err)
	}
	want := []string{
		"verify",
		"--certificate-identity", "https://github.com/gma1k/podtrace/.github/workflows/release.yml@refs/tags/v1.2.3",
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
		"ghcr.io/gma1k/podtrace@sha256:abc",
	}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("cosign ran with %q, want %q", args, want)
	}
	if _, err := runDigestVerification(t, "1"); err == nil {
		t.Error("the job carries on after cosign rejects the digest")
	}
}

func TestTheOLMDigestIsVerifiedBeforeTheBundleIsSubmitted(t *testing.T) {
	position := map[string]int{}
	for i, s := range readWorkflow(t, "release.yml").Jobs["olm-bundle"].Steps {
		position[s.Name] = i + 1
	}
	resolve, verify, submit := position["Resolve the image digest"], position["Verify the release signed this digest"], position["Submit bundle to community-operators"]
	if resolve == 0 || resolve >= verify || verify >= submit {
		t.Errorf("steps run as resolve=%d verify=%d submit=%d, want that order", resolve, verify, submit)
	}
}
