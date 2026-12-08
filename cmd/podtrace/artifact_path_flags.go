package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gma1k/podtrace/internal/config"
)

// resolveArtifactPathFlags checks --summary-file and --termination-message-path
// before tracing starts, since both are written only when the trace ends.
func resolveArtifactPathFlags() error {
	var err error
	if summaryFile, err = resolveArtifactPathFlag("summary-file", summaryFile); err != nil {
		return err
	}
	terminationMessagePath, err = resolveArtifactPathFlag("termination-message-path", terminationMessagePath)
	return err
}

// resolveArtifactPathFlag makes a relative path absolute against the current
// directory and requires its directory to exist.
func resolveArtifactPathFlag(flag, path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if config.ArtifactBaseDir() != "" {
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("--%s %q must be an absolute path", flag, path)
		}
		return path, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("--%s %q: %w", flag, path, err)
	}
	dir := filepath.Dir(abs)
	info, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("--%s %q: directory %s: %w", flag, path, dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("--%s %q: %s is not a directory", flag, path, dir)
	}
	return abs, nil
}
