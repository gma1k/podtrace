//go:build linux

package probes

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestALinkTargetThatFillsTheBufferIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := strings.Repeat("x", 16)
	symlink(t, target, filepath.Join(dir, "link"))
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, _, err := readlinkInto(fd, "link", make([]byte, len(target))); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Fatalf("a target that fills the buffer: %v", err)
	}
	got, isLink, err := readlinkInto(fd, "link", make([]byte, len(target)+1))
	if err != nil || !isLink || got != target {
		t.Fatalf("readlinkInto = %q, %v, %v", got, isLink, err)
	}
}
