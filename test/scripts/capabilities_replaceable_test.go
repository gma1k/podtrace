package scripts

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func setupCapabilitiesScript(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("../../scripts/setup-capabilities.sh")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func stubGetent(t *testing.T, entry string) string {
	t.Helper()
	dir := t.TempDir()
	body := "#!/bin/sh\n"
	if entry != "" {
		body += fmt.Sprintf("echo '%s'\n", entry)
	} else {
		body += "exit 2\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "getent"), []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func binaryIn(t *testing.T, dirMode, fileMode os.FileMode) (string, uint32) {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "podtrace")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, fileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	info, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	return binary, info.Sys().(*syscall.Stat_t).Gid
}

func checkReplaceable(t *testing.T, binary, getentDir string) (string, error) {
	t.Helper()
	script := setupCapabilitiesScript(t)
	cmd := exec.Command("bash", "-c", `source "$1"; BINARY="$2"; check_binary_not_replaceable`, "bash", script, binary)
	cmd.Env = append(os.Environ(), "PATH="+getentDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestTheBinaryIsAcceptedWhenOnlyItsOwnersPrivateGroupCanWrite(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		dirMode, fileMode os.FileMode
		entry             func(gid uint32) string
		accepted          bool
		sticky            bool
	}{
		"umask 002 build in a private group":   {0o775, 0o775, func(g uint32) string { return fmt.Sprintf("%s:x:%d:", me.Username, g) }, true, false},
		"private group listing only its owner": {0o775, 0o775, func(g uint32) string { return fmt.Sprintf("%s:x:%d:%s", me.Username, g, me.Username) }, true, false},
		"group shared with another user":       {0o775, 0o775, func(g uint32) string { return fmt.Sprintf("%s:x:%d:%s,mallory", me.Username, g, me.Username) }, false, false},
		"owner's group is a different group":   {0o775, 0o775, func(g uint32) string { return fmt.Sprintf("%s:x:%d:", me.Username, g+1) }, false, false},
		"group named after someone else":       {0o775, 0o775, func(g uint32) string { return fmt.Sprintf("staff:x:%d:", g) }, false, false},
		"no private group at all":              {0o775, 0o775, func(uint32) string { return "" }, false, false},
		"group-writable binary, shared group":  {0o755, 0o775, func(g uint32) string { return fmt.Sprintf("%s:x:%d:mallory", me.Username, g) }, false, false},
		"world-writable binary":                {0o755, 0o757, func(g uint32) string { return fmt.Sprintf("%s:x:%d:", me.Username, g) }, false, false},
		"world-writable directory":             {0o777, 0o755, func(g uint32) string { return fmt.Sprintf("%s:x:%d:", me.Username, g) }, false, false},
		"sticky world-writable directory":      {0o777, 0o755, func(g uint32) string { return fmt.Sprintf("%s:x:%d:", me.Username, g) }, true, true},
		"nothing writable by others":           {0o755, 0o755, func(uint32) string { return "" }, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			dirMode := tt.dirMode
			if tt.sticky {
				dirMode |= os.ModeSticky
			}
			binary, gid := binaryIn(t, dirMode, tt.fileMode)
			out, err := checkReplaceable(t, binary, stubGetent(t, tt.entry(gid)))
			if (err == nil) != tt.accepted {
				t.Fatalf("accepted = %v, want %v: %s", err == nil, tt.accepted, out)
			}
			if !tt.accepted && !strings.Contains(out, "writable by other users") {
				t.Errorf("refusal does not say why: %s", out)
			}
		})
	}
}

func TestSourcingTheScriptDoesNotRunIt(t *testing.T) {
	out, err := exec.Command("bash", "-c", `source "$1"; echo sourced`, "bash", setupCapabilitiesScript(t)).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "sourced" {
		t.Fatalf("sourcing ran the script: %v %s", err, out)
	}
}
