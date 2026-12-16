//go:build linux

package probes

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// resolveWithinRoot expands every symlink in containerPath as if root were
// "/", returning a clean absolute path relative to root.
//
// It walks from a descriptor of each directory already resolved, so every
// step is one lookup of one name. Resolving each prefix as a path from root
// again instead costs the prefix's depth per step, and the depth squared for
// a path: a pod that maps thousands of files at the bottom of a deep tree
// would hold every attach on the node for hours.
func resolveWithinRoot(root, containerPath string) (string, bool) {
	rootFd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false
	}
	w := &rootWalk{dirs: []int{rootFd}}
	defer w.close()

	pending := splitPath(containerPath)
	links := 0
	for steps := 0; len(pending) > 0; steps++ {
		if steps == maxResolveSteps {
			return "", false
		}
		name := pending[0]
		pending = pending[1:]
		if name == ".." {
			w.up()
			continue
		}
		target, isLink, err := readlinkIn(w.dir(), name)
		if err != nil {
			return "", false
		}
		if !isLink {
			if len(pending) > 0 && !w.down(name) {
				return "", false
			}
			if len(pending) == 0 {
				w.names = append(w.names, name)
			}
			continue
		}
		if links++; links > maxRootSymlinks {
			return "", false
		}
		if filepath.IsAbs(target) {
			w.toRoot()
		}
		pending = append(splitPath(target), pending...)
	}
	return "/" + strings.Join(w.names, "/"), true
}

// rootWalk is the directories a resolution has passed through: a descriptor
// of each, the root first, and the names leading to them.
type rootWalk struct {
	dirs  []int
	names []string
}

func (w *rootWalk) dir() int { return w.dirs[len(w.dirs)-1] }

// down moves into name, a directory in the current one, without following
// it should it have been swapped for a symlink since it was read. A name
// that is not a directory has nothing below it, so the walk ends there.
func (w *rootWalk) down(name string) bool {
	fd, err := unix.Openat(w.dir(), name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	w.dirs = append(w.dirs, fd)
	w.names = append(w.names, name)
	return true
}

// up moves to the parent directory; at the root it stays there.
func (w *rootWalk) up() {
	if len(w.dirs) > 1 {
		_ = unix.Close(w.dir())
		w.dirs = w.dirs[:len(w.dirs)-1]
		w.names = w.names[:len(w.names)-1]
	}
}

// toRoot moves back to the root, for an absolute symlink.
func (w *rootWalk) toRoot() {
	for len(w.dirs) > 1 {
		w.up()
	}
}

func (w *rootWalk) close() {
	for _, fd := range w.dirs {
		_ = unix.Close(fd)
	}
}

// readlinkIn reads name in dir as a symlink. isLink is false, with no
// error, for a name that exists and is not one.
func readlinkIn(dir int, name string) (target string, isLink bool, err error) {
	return readlinkInto(dir, name, make([]byte, unix.PathMax))
}

// readlinkInto is readlinkIn reading into buf, and refusing a target that
// fills it, since that target may have been cut short.
func readlinkInto(dir int, name string, buf []byte) (target string, isLink bool, err error) {
	n, err := unix.Readlinkat(dir, name, buf)
	if errors.Is(err, unix.EINVAL) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if n == len(buf) {
		return "", false, unix.ENAMETOOLONG
	}
	return string(buf[:n]), true, nil
}
