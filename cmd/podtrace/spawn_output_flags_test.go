package main

import (
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	pkgkube "github.com/gma1k/podtrace/internal/kubernetes"
	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
)

func outputFlagsCmd(t *testing.T, set map[string]string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	for _, name := range []string{"summary-file", "termination-message-path", "exporter-from-file", "report-to"} {
		cmd.Flags().String(name, "", "")
	}
	for name, value := range set {
		if err := cmd.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	return cmd
}

func TestCheckSpawnOutputFlagsRefusesPodLocalFiles(t *testing.T) {
	for _, name := range []string{"summary-file", "termination-message-path", "exporter-from-file"} {
		t.Run(name, func(t *testing.T) {
			err := checkSpawnOutputFlags(outputFlagsCmd(t, map[string]string{name: "/tmp/x"}), "reporter")
			if err == nil || !strings.Contains(err.Error(), "--"+name) || !strings.Contains(err.Error(), "--local") {
				t.Errorf("checkSpawnOutputFlags(--%s) = %v, want a refusal naming the flag and --local", name, err)
			}
		})
	}
}

func TestCheckSpawnOutputFlagsRefusesReportToWithoutAServiceAccount(t *testing.T) {
	cmd := outputFlagsCmd(t, map[string]string{"report-to": "configmap/ns/name"})
	err := checkSpawnOutputFlags(cmd, "")
	if err == nil || !strings.Contains(err.Error(), "--service-account") || !strings.Contains(err.Error(), "--local") {
		t.Errorf("checkSpawnOutputFlags = %v, want a refusal naming --service-account and --local", err)
	}
	if err := checkSpawnOutputFlags(cmd, "reporter"); err != nil {
		t.Errorf("--report-to with a service account refused: %v", err)
	}
	if err := checkSpawnOutputFlags(outputFlagsCmd(t, map[string]string{"report-to": ""}), ""); err != nil {
		t.Errorf("an empty --report-to refused: %v", err)
	}
	if err := checkSpawnOutputFlags(outputFlagsCmd(t, nil), ""); err != nil {
		t.Errorf("no output flags refused: %v", err)
	}
}

func spawnWith(t *testing.T, flags map[string]string) (bool, error) {
	t.Helper()
	saveSpawnGlobals(t)
	saveNodespawnGlobals(t)
	t.Setenv(nodespawn.EnvNodeLocalSentinel, "")
	t.Setenv("PODTRACE_SPAWN_NAMESPACE", "")
	localMode = false
	spawnImage = "ghcr.io/gma1k/podtrace:test"
	return maybeSpawnOnNode(context.Background(), nil, outputFlagsCmd(t, flags),
		clusterResolver{}, pkgkube.TargetSelection{AllInNamespace: true, Namespaces: []string{"default"}})
}

func TestMaybeSpawnOnNodeRefusesARelativeBTFFileFromTheEnvironment(t *testing.T) {
	t.Setenv("PODTRACE_BTF_FILE", "btf/vmlinux")

	handled, err := spawnWith(t, nil)

	if !handled || err == nil || !strings.Contains(err.Error(), "PODTRACE_BTF_FILE") {
		t.Fatalf("maybeSpawnOnNode = (%v, %v), want the PODTRACE_BTF_FILE refusal", handled, err)
	}
}

func TestMaybeSpawnOnNodeRefusesSummaryFileBeforeSpawning(t *testing.T) {
	handled, err := spawnWith(t, map[string]string{"summary-file": "out.json"})

	if !handled || err == nil || !strings.Contains(err.Error(), "--summary-file") {
		t.Fatalf("maybeSpawnOnNode = (%v, %v), want the summary-file refusal", handled, err)
	}
}
