//go:build !linux

package probes

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// resolveWithinRoot expands every symlink in containerPath as if root were
// "/", returning a clean absolute path relative to root.
func resolveWithinRoot(root, containerPath string) (string, bool) {
	pending := splitPath(containerPath)
	resolved := "/"
	links := 0
	for steps := 0; len(pending) > 0; steps++ {
		if steps == maxResolveSteps {
			return "", false
		}
		name := pending[0]
		pending = pending[1:]
		if name == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		target, err := os.Readlink(filepath.Join(root, next))
		if errors.Is(err, syscall.EINVAL) {
			resolved = next
			continue
		}
		if err != nil {
			return "", false
		}
		links++
		if links > maxRootSymlinks {
			return "", false
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		pending = append(splitPath(target), pending...)
	}
	return resolved, true
}
