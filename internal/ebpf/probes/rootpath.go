package probes

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gma1k/podtrace/internal/config"
)

const maxRootSymlinks = 40

// maxResolveSteps bounds the path segments, its own and those its symlinks
// expand to, that resolving one path inside a root walks. A traced pod
// chooses the paths it maps; real library paths take a few dozen steps.
const maxResolveSteps = 256

// procRoot is the host path of pid's root directory.
func procRoot(pid uint32) string {
	return filepath.Join(config.ProcBasePath, fmt.Sprintf("%d", pid), "root")
}

// splitProcRoot splits a path inside a process's root, <proc>/<pid>/root/rel,
// into that root and rel.
func splitProcRoot(path string) (root, rel string, ok bool) {
	base := filepath.Clean(config.ProcBasePath) + string(filepath.Separator)
	rest, found := strings.CutPrefix(filepath.Clean(path), base)
	if !found {
		return "", "", false
	}
	pid, after, found := strings.Cut(rest, string(filepath.Separator))
	if !found || pid == "" || strings.Trim(pid, "0123456789") != "" {
		return "", "", false
	}
	rel, found = strings.CutPrefix(after, "root"+string(filepath.Separator))
	if !found || rel == "" {
		return "", "", false
	}
	return filepath.Join(base, pid, "root"), rel, true
}

// fileInProcRoot resolves a path reported by a traced process against that
// process's own rootfs.
func fileInProcRoot(pid uint32, containerPath string) string {
	if containerPath == "" || strings.HasPrefix(containerPath, "[") {
		return ""
	}
	return fileWithinRoot(procRoot(pid), containerPath)
}

// fileWithinRoot returns the host path of the regular file containerPath
// names inside root, or "" when there is none.
func fileWithinRoot(root, containerPath string) string {
	resolved, ok := resolveWithinRoot(root, containerPath)
	if !ok {
		return ""
	}
	hostPath := filepath.Join(root, resolved)
	if !confirmWithinRoot(root, resolved, hostPath) {
		return ""
	}
	return hostPath
}

// splitPath returns the non-empty, non-"." segments of p.
func splitPath(p string) []string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if seg != "" && seg != "." {
			out = append(out, seg)
		}
	}
	return out
}
