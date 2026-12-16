package probes

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/gma1k/podtrace/internal/hostfs"
	"github.com/gma1k/podtrace/internal/procfs"
	"github.com/gma1k/podtrace/internal/procmaps"
)

// resolveMappedFile turns a /proc/<pid>/maps entry into a host path naming the
// exact file the traced process mapped.
//
// Resolution stays inside the target's own namespace: either through
// /proc/<pid>/map_files, which the kernel resolves to the backing inode with no
// pathname involved, or through /proc/<pid>/root, which pins the lookup to the
// target's rootfs. The pathname is never interpreted in the agent's own mount
// namespace. On a Kubernetes node that pathname is untrusted input — a pod that
// creates "/usr/lib/x86_64-linux-gnu/libssl.so.3 X" in its own rootfs and maps
// it would otherwise steer the privileged agent onto the node's real libssl and
// have it attach SSL_write/SSL_read uprobes to every process on the host.
//
// map_files wins whenever the two disagree, which also covers a pathname the
// target has since replaced with a symlink out of its rootfs.
func resolveMappedFile(pid uint32, e procmaps.Entry) string {
	backing := fileInProcMapFiles(pid, e.AddrRange)

	var named string
	if e.Named() && !e.Deleted {
		named = fileInProcRoot(pid, e.Path)
	}

	if named == "" {
		if e.Executable() {
			return backing
		}
		return ""
	}
	if backing == "" || sameHostFile(named, backing) {
		return named
	}
	return backing
}

// sameHostFile reports whether two paths name the same inode.
func sameHostFile(a, b string) bool {
	ai, err := hostfs.Stat(a)
	if err != nil {
		return false
	}
	bi, err := hostfs.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}

// maxMappingsResolved bounds the mappings one scan of a process's maps
// resolves to host files.
const maxMappingsResolved = 256

// mappedFilesMatching returns the resolved host paths of every file-backed
// mapping in pid's address space whose pathname contains one of patterns,
// deduplicated by inode so the several segments a shared library is mapped
// through yield one attach target. It resolves at most maxMappingsResolved
// mappings.
func mappedFilesMatching(pid uint32, patterns []string) []string {
	started, timed := processStartTimeOf(pid)

	var paths []string
	seen := make(map[string]struct{})
	mapped := make(map[mappedFileID]struct{})
	resolutions := 0

	err := procmaps.ScanProcess(pid, func(e procmaps.Entry) bool {
		if !e.Named() || !containsAnyPattern(e.Path, patterns) {
			return true
		}
		id := mappedFileID{device: e.Device, inode: e.Inode}
		if _, dup := mapped[id]; dup && e.Inode != 0 {
			return true
		}
		if resolutions++; resolutions > maxMappingsResolved {
			return false
		}
		resolved := resolveMappedFile(pid, e)
		key := inodeKey(resolved)
		if key == "" {
			return true
		}
		if e.Inode != 0 {
			mapped[id] = struct{}{}
		}
		if _, dup := seen[key]; dup {
			return true
		}
		seen[key] = struct{}{}
		paths = append(paths, resolved)
		return true
	})
	if err != nil {
		return nil
	}
	if timed && !sameProcess(pid, started) {
		return nil
	}
	return paths
}

// mappedFileID is the file a maps line names by its device and inode columns.
type mappedFileID struct {
	device string
	inode  uint64
}

var processStartTimeOf = processStartTime

// processStartTime reads pid's start time, field 22 of /proc/<pid>/stat,
// which tells a process apart from a later one that reuses its pid.
func processStartTime(pid uint32) (uint64, bool) {
	data, err := procfs.ReadFile(fmt.Sprintf("%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(data)
	rp := strings.LastIndex(s, ")")
	if rp < 0 {
		return 0, false
	}
	fields := strings.Fields(s[rp+1:])
	if len(fields) < 20 {
		return 0, false
	}
	started, err := strconv.ParseUint(fields[19], 10, 64)
	return started, err == nil
}

// ProcessStartTime exposes processStartTime to callers outside this package
// that need to order or identify processes, such as picking a container's
// entrypoint from its cgroup.
func ProcessStartTime(pid uint32) (uint64, bool) {
	return processStartTime(pid)
}

// sameProcess reports whether pid still names the process that started at
// started. Paths resolved through /proc/<pid> after the target exited and
// its pid was reused would name files in an unrelated process's rootfs.
func sameProcess(pid uint32, started uint64) bool {
	now, ok := processStartTimeOf(pid)
	return ok && now == started
}

func containsAnyPattern(s string, patterns []string) bool {
	for _, p := range patterns {
		if p != "" && strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// inodeKey identifies a file by device and inode so that the same library
// reached through different paths is only attached once.
func inodeKey(path string) string {
	info, err := hostfs.Stat(path)
	if err != nil || info.IsDir() {
		return ""
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return path
	}
	return fmt.Sprintf("%d:%d", uint64(sys.Dev), sys.Ino)
}
