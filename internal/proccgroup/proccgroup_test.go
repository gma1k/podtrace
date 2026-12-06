package proccgroup

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/procfs"
	"github.com/gma1k/podtrace/internal/sysfs"
)

func fakeProcCgroup(t *testing.T, pid, content string) (cgroupRoot string) {
	t.Helper()
	procRoot := t.TempDir()
	cgroupRoot = t.TempDir()
	if content != "" {
		dir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	previousProc, previousCgroup := config.ProcBasePath, config.CgroupBasePath
	config.SetProcBasePath(procRoot)
	config.SetCgroupBasePath(cgroupRoot)
	procfs.ResetForTesting()
	sysfs.ResetForTesting()
	t.Cleanup(func() {
		config.SetProcBasePath(previousProc)
		config.SetCgroupBasePath(previousCgroup)
		procfs.ResetForTesting()
		sysfs.ResetForTesting()
	})
	return cgroupRoot
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sys().(*syscall.Stat_t).Ino
}

func noRoot() (string, bool) { return "", false }

func TestIDIsTheInodeOfTheCgroupV2Directory(t *testing.T) {
	root := fakeProcCgroup(t, "4242", "12:memory:/ignored\n0::/kubepods.slice/pod-a\n")
	dir := filepath.Join(root, "kubepods.slice", "pod-a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := IDWithin(4242, noRoot)
	if want := inode(t, dir); !ok || got != want {
		t.Fatalf("IDWithin = %d, %v; want %d", got, ok, want)
	}
}

func TestAPathClimbingOutOfTheNamespaceResolvesUnderItsRoot(t *testing.T) {
	root := fakeProcCgroup(t, "4244", "0::/../pod-b/ctr\n")
	dir := filepath.Join(root, "kubepods", "pod-b", "ctr")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := IDWithin(4244, func() (string, bool) { return "kubepods/pod-agent", true })
	if want := inode(t, dir); !ok || got != want {
		t.Fatalf("IDWithin = %d, %v; want %d", got, ok, want)
	}
}

func TestIDIsUnverifiable(t *testing.T) {
	cases := map[string]string{
		"no process":            "",
		"cgroup v1 only":        "4:memory:/kubepods/pod-a\n",
		"outside the namespace": "0::/../../kubepods.slice/pod-a\n",
		"directory gone":        "0::/kubepods.slice/missing\n",
		"relative path":         "0::kubepods.slice\n",
		"climbs back down":      "0::/a/../b\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			fakeProcCgroup(t, "4243", content)
			if id, ok := IDWithin(4243, noRoot); ok {
				t.Fatalf("IDWithin = %d, want unverifiable", id)
			}
		})
	}
}

func TestIDUsesThisProcesssNamespaceRoot(t *testing.T) {
	root := fakeProcCgroup(t, "4247", "0::/pod-c\n")
	dir := filepath.Join(root, "pod-c")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := ID(4247)
	if want := inode(t, dir); !ok || got != want {
		t.Fatalf("ID = %d, %v; want %d", got, ok, want)
	}
}

func TestHostPath(t *testing.T) {
	at := func() (string, bool) { return "a/b", true }
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"/x/y", "/x/y", true},
		{"/", "/", true},
		{"/../c", "/a/c", true},
		{"/../../c/d", "/c/d", true},
		{"/../../../../c", "/c", true},
		{"/x/../y", "", false},
		{"/../x/..", "", false},
		{"/x..y", "/x..y", true},
	}
	for _, c := range cases {
		got, ok := HostPath(c.in, at)
		if ok != c.ok || got != c.want {
			t.Errorf("HostPath(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if got, ok := HostPath("/../c", noRoot); ok {
		t.Fatalf("HostPath = %q with no known namespace root", got)
	}
}

func TestTheNamespaceRootIsTheCgroupListingThisProcess(t *testing.T) {
	root := fakeProcCgroup(t, "4246", "")
	agent := filepath.Join(root, "kubepods", "pod-agent", "agent")
	if err := os.MkdirAll(agent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agent, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := findNamespaceRoot()
	if !ok || got != "kubepods/pod-agent/agent" {
		t.Fatalf("namespace root = %q, %v", got, ok)
	}
}
