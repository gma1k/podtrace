package v1alpha1_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes/scheme"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestExampleTracerConfigAgentMemoryCoversTheSessionLimit(t *testing.T) {
	exDir := findExamplesDir(t)
	entries, err := os.ReadDir(exDir)
	if err != nil {
		t.Fatal(err)
	}
	utilruntime.Must(podtracev1alpha1.AddToScheme(scheme.Scheme))
	decoder := scheme.Codecs.UniversalDeserializer()

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(exDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range splitYAMLDocuments(raw) {
			if !hasNonCommentContent(doc) {
				continue
			}
			obj, _, err := decoder.Decode(doc, nil, nil)
			if err != nil {
				continue
			}
			tc, ok := obj.(*podtracev1alpha1.TracerConfig)
			if !ok {
				continue
			}
			agent, agentSet := tc.Spec.Agent.Resources.Limits[corev1.ResourceMemory]
			session, sessionSet := tc.Spec.Session.Resources.Limits[corev1.ResourceMemory]
			if !agentSet || !sessionSet {
				continue
			}
			checked++
			if agent.Cmp(session) < 0 {
				t.Errorf("%s: agent memory limit %s is below the session limit %s; an agent loads the same eBPF object as a session", e.Name(), agent.String(), session.String())
			}
		}
	}
	if checked == 0 {
		t.Fatal("no example TracerConfig sets both agent and session memory limits")
	}
}
