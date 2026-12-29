package operator

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestNoPodDependsOnTheHostBTFDirectoryExisting(t *testing.T) {
	for name, spec := range map[string]podtracev1alpha1.TracerConfigSpec{
		"auto": {BTFMode: podtracev1alpha1.BTFModeAuto},
		"host": {BTFMode: podtracev1alpha1.BTFModeHost},
		"file": {
			BTFMode:   podtracev1alpha1.BTFModeFile,
			BTFSource: &podtracev1alpha1.BTFSource{HostPath: "/var/lib/podtrace/vmlinux.btf"},
		},
	} {
		config := &podtracev1alpha1.TracerConfig{Spec: spec}
		for role, pod := range map[string]corev1.PodSpec{
			"agent":   buildAgentDaemonSetSpec(config, "podtrace-system").Template.Spec,
			"session": sessionPodSpec(t, config),
		} {
			for _, v := range pod.Volumes {
				if v.HostPath != nil && strings.HasPrefix(v.HostPath.Path, "/sys/kernel/btf") {
					t.Errorf("btfMode=%s: the %s pod mounts %s; a kernel built without BTF has no such "+
						"directory, so the pod never starts there", name, role, v.HostPath.Path)
				}
			}
		}
	}
}

func TestAnUnusableBTFSourceIsReportedAsAnAgentThatStaysNotReady(t *testing.T) {
	config := &podtracev1alpha1.TracerConfig{Spec: podtracev1alpha1.TracerConfigSpec{BTFMode: podtracev1alpha1.BTFModeFile}}
	if msg := reconciledMessageFor(config, ""); !strings.Contains(msg, "NotReady (btf_unavailable)") {
		t.Errorf("message = %q, want what a node without host BTF will show", msg)
	}
}
