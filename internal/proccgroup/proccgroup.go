// Package proccgroup resolves which cgroup a process is in now, so code that
// reads /proc/<pid> long after an event can check the pid still belongs to
// the cgroup that emitted it.
package proccgroup

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/procfs"
	"github.com/gma1k/podtrace/internal/sysfs"
)

// NamespaceRoot is where this process's cgroup namespace root sits in the
// host hierarchy: the cgroup that lists this process, found once.
var NamespaceRoot = sync.OnceValues(findNamespaceRoot)

func findNamespaceRoot() (string, bool) {
	return sysfs.CgroupFindProcess(os.Getpid())
}

// ID resolves the cgroup v2 id of the process now holding pid.
func ID(pid uint32) (uint64, bool) {
	return IDWithin(pid, NamespaceRoot)
}

// IDWithin is ID with the namespace root found by root, for a caller that
// replaces it in tests.
func IDWithin(pid uint32, root func() (string, bool)) (uint64, bool) {
	data, err := procfs.ReadFile(strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		hostPath, ok := HostPath(path, root)
		if !ok {
			return 0, false
		}
		var st syscall.Stat_t
		if err := syscall.Stat(filepath.Join(config.CgroupBasePath, hostPath), &st); err != nil || st.Ino == 0 {
			return 0, false
		}
		return st.Ino, true
	}
	return 0, false
}

// HostPath turns a cgroup path as /proc/<pid>/cgroup shows it into one under
// the host's cgroup root.
func HostPath(path string, root func() (string, bool)) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	climbs := 0
	for climbs < len(parts) && parts[climbs] == ".." {
		climbs++
	}
	for _, p := range parts[climbs:] {
		if p == ".." {
			return "", false
		}
	}
	if climbs == 0 {
		return path, true
	}
	at, ok := root()
	if !ok {
		return "", false
	}
	return filepath.Join("/", at, path), true
}
