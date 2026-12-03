package nodespawn

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	machineIDDirectory = "podtrace"
	machineIDFile      = "machine-id"
	machineIDBytes     = 16
)

// MachineID returns a random identifier this user's CLI keeps in its config
// directory, created on first use, or "" when it cannot be kept. It names
// the workstation that owns a spawn pod on every platform.
var MachineID = sync.OnceValue(func() string {
	return persistentMachineID(os.UserConfigDir)
})

func persistentMachineID(configDirectory func() (string, error)) string {
	base, err := configDirectory()
	if err != nil || base == "" {
		return ""
	}
	directory := filepath.Join(base, machineIDDirectory)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return ""
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()

	if data, err := root.ReadFile(machineIDFile); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		if id, ok := parseMachineID(data); ok {
			return id
		}
		_ = root.Remove(machineIDFile)
	}
	for range 2 {
		f, err := createMachineIDFile(root)
		if errors.Is(err, fs.ErrExist) {
			if data, readErr := root.ReadFile(machineIDFile); readErr == nil {
				if id, ok := parseMachineID(data); ok {
					return id
				}
			}
			continue
		}
		if err != nil {
			return ""
		}
		buf := make([]byte, machineIDBytes)
		_, _ = rand.Read(buf)
		id := hex.EncodeToString(buf)
		_, writeErr := io.WriteString(f, id+"\n")
		if closeErr := f.Close(); writeErr != nil || closeErr != nil {
			return ""
		}
		return id
	}
	return ""
}

// createMachineIDFile creates the machine-id file only if no other CLI has,
// so two first runs never write different IDs. Overridable for tests.
var createMachineIDFile = func(root *os.Root) (io.WriteCloser, error) {
	return root.OpenFile(machineIDFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func parseMachineID(data []byte) (string, bool) {
	id := strings.TrimSpace(string(data))
	if len(id) != 2*machineIDBytes {
		return "", false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", false
	}
	return id, true
}
