package filter

import "testing"

func stubNamespaceRoot(t *testing.T, root string, ok bool) {
	t.Helper()
	orig := namespaceRoot
	namespaceRoot = func() (string, bool) { return root, ok }
	t.Cleanup(func() { namespaceRoot = orig })
}

func TestAPidSeenFromAPrivateCgroupNamespaceIsMatchedOnItsHostPath(t *testing.T) {
	stubStartTicks(t, func(uint32) (uint64, bool) { return 100, true })
	stubNamespaceRoot(t, "/kubepods/besteffort/podagent/agent", true)
	content := "0::/../../../burstable/podA/app"
	stubCgroupFile(t, &content, nil)

	f := NewCgroupFilter()
	f.SetCgroupPath("/kubepods/burstable/podA/app")
	if !f.IsPIDInCgroup(4242) {
		t.Fatal("a targeted process listed relative to the agent's cgroup namespace was refused")
	}
}

func TestAPidOutsideTheTargetIsStillRefusedAfterResolvingItsPath(t *testing.T) {
	stubStartTicks(t, func(uint32) (uint64, bool) { return 100, true })
	stubNamespaceRoot(t, "/kubepods/besteffort/podagent/agent", true)
	content := "0::/../../../burstable/podB/app"
	stubCgroupFile(t, &content, nil)

	f := NewCgroupFilter()
	f.SetCgroupPath("/kubepods/burstable/podA/app")
	if f.IsPIDInCgroup(4242) {
		t.Fatal("a process of another pod was admitted")
	}
}

func TestARelativePathIsRefusedWhenTheNamespaceRootIsUnknown(t *testing.T) {
	stubStartTicks(t, func(uint32) (uint64, bool) { return 100, true })
	stubNamespaceRoot(t, "", false)
	content := "0::/../../../burstable/podA/app"
	stubCgroupFile(t, &content, nil)

	f := NewCgroupFilter()
	f.SetCgroupPath("/kubepods/burstable/podA/app")
	if f.IsPIDInCgroup(4242) {
		t.Fatal("an unresolved relative path matched a target")
	}
}
