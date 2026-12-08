package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/kubernetes"
)

func failOnClusterAccess(t *testing.T) {
	t.Helper()
	resolverFactory = func() (kubernetes.PodResolverInterface, error) {
		t.Fatal("cluster contacted before the flags were validated")
		return nil, nil
	}
}

func saveArtifactPathFlags(t *testing.T) {
	t.Helper()
	origSummary, origTermination := summaryFile, terminationMessagePath
	t.Cleanup(func() { summaryFile, terminationMessagePath = origSummary, origTermination })
}

func TestADiagnoseDurationOutOfBoundsIsRefusedBeforeAnyClusterAccess(t *testing.T) {
	cases := map[string]string{
		"0s":   "must be positive",
		"-5s":  "must be positive",
		"100h": "cannot exceed",
	}
	for value, want := range cases {
		t.Run(value, func(t *testing.T) {
			saveRunPodtraceGlobals(t)
			resetRunPodtraceGlobals()
			failOnClusterAccess(t)
			diagnoseDuration = value

			err := runPodtrace(cmdWithNamespaceChanged(), []string{"test-pod"})
			if err == nil || !strings.Contains(err.Error(), "invalid --diagnose duration") || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %v, want an invalid --diagnose duration that %s", err, want)
			}
		})
	}
}

func TestASummaryFileInAMissingDirectoryIsRefusedBeforeAnyClusterAccess(t *testing.T) {
	saveRunPodtraceGlobals(t)
	resetRunPodtraceGlobals()
	saveArtifactPathFlags(t)
	failOnClusterAccess(t)
	summaryFile = filepath.Join(t.TempDir(), "missing", "summary.json")

	err := runPodtrace(cmdWithNamespaceChanged(), []string{"test-pod"})
	if err == nil || !strings.Contains(err.Error(), "--summary-file") {
		t.Fatalf("error %v, want a --summary-file error", err)
	}
}

func TestABadTerminationMessagePathIsRefusedBeforeAnyClusterAccess(t *testing.T) {
	saveRunPodtraceGlobals(t)
	resetRunPodtraceGlobals()
	saveArtifactPathFlags(t)
	failOnClusterAccess(t)
	terminationMessagePath = filepath.Join(t.TempDir(), "missing", "message")

	err := runPodtrace(cmdWithNamespaceChanged(), []string{"test-pod"})
	if err == nil || !strings.Contains(err.Error(), "--termination-message-path") {
		t.Fatalf("error %v, want a --termination-message-path error", err)
	}
}

func TestARelativeArtifactPathIsMadeAbsoluteAgainstTheWorkingDirectory(t *testing.T) {
	t.Setenv(config.EnvArtifactBaseDir, "")
	dir := t.TempDir()
	t.Chdir(dir)
	got, err := resolveArtifactPathFlag("summary-file", "out.json")
	if err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	if got != filepath.Join(wd, "out.json") {
		t.Errorf("path %q, want it under %s", got, wd)
	}
}

func TestResolveArtifactPathFlagRefusesWhatCannotBeWritten(t *testing.T) {
	t.Setenv(config.EnvArtifactBaseDir, "")
	dir := t.TempDir()
	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing", "out.json"), filepath.Join(notADir, "out.json")} {
		if _, err := resolveArtifactPathFlag("summary-file", path); err == nil {
			t.Errorf("%s accepted", path)
		}
	}
	if got, err := resolveArtifactPathFlag("summary-file", ""); got != "" || err != nil {
		t.Errorf("empty flag: %q, %v", got, err)
	}
}

func TestInsideASessionJobAnArtifactPathMustAlreadyBeAbsolute(t *testing.T) {
	t.Setenv(config.EnvArtifactBaseDir, "/var/run/podtrace")
	if _, err := resolveArtifactPathFlag("summary-file", "summary.json"); err == nil {
		t.Error("a relative path accepted inside a session Job")
	}
	for _, path := range []string{"/var/run/podtrace/summary.json", "/dev/termination-log"} {
		if got, err := resolveArtifactPathFlag("summary-file", path); got != path || err != nil {
			t.Errorf("%s: %q, %v", path, got, err)
		}
	}
}

func TestARelativeArtifactPathIsRefusedWhenTheWorkingDirectoryIsGone(t *testing.T) {
	t.Setenv(config.EnvArtifactBaseDir, "")
	dir := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveArtifactPathFlag("summary-file", "out.json"); err == nil {
		t.Error("a relative path accepted without a working directory to resolve it against")
	}
}
