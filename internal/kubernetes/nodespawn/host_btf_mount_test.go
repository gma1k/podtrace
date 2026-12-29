package nodespawn

import (
	"strings"
	"testing"
)

func TestTheSpawnPodStartsOnAKernelWithoutBTF(t *testing.T) {
	for _, file := range []string{"", "/var/lib/podtrace/vmlinux.btf"} {
		opts := baseOpts()
		opts.BTFFile = file
		pod, err := BuildPodSpec(opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range pod.Spec.Volumes {
			if v.HostPath != nil && strings.HasPrefix(v.HostPath.Path, "/sys/kernel/btf") {
				t.Errorf("--btf-file=%q: the pod mounts %s, which does not exist on a kernel built without BTF",
					file, v.HostPath.Path)
			}
		}
	}
}
