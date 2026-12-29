package chainsaw

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fakeKubectl = `#!/bin/sh
case "$*" in
*"get tracerconfig"*) printf podtrace-system ;;
*" logs refused"*) echo '{"msg":"tracer backend unavailable","reason":"btf_unavailable"}' ;;
*" logs "*) echo '{"msg":"tracer backend ready"}' ;;
*"-o wide"*) ;;
*"get pods"*) printf '%b' "${PODS}" ;;
*) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func runRefusesBTF(t *testing.T, pods string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "lib/agent-refuses-btf.sh", "garbage.btf", "default", "2")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "PODS="+pods, "POLL_SECONDS=0.1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestTheUnloadableBlobCheckAcceptsOnlyARefusal(t *testing.T) {
	const garbage, good = "/etc/podtrace/btf/garbage.btf", "/etc/podtrace/btf/vmlinux.btf"
	for name, tc := range map[string]struct {
		pods, says string
		passes     bool
	}{
		"refused and unready":           {`refused,` + garbage + `,False\nold,` + good + `,True\n`, "refused garbage.btf", true},
		"file ignored":                  {`new,` + garbage + `,True\n`, "is Ready although", false},
		"one refused, another ignored":  {`refused,` + garbage + `,False\nnew,` + garbage + `,True\n`, "is Ready although", false},
		"only an ordinary rollout":      {`new,` + garbage + `,False\nold,` + good + `,True\n`, "no agent reported", false},
		"refusal of some other blob":    {`refused,` + good + `,False\n`, "no agent reported", false},
		"pod without the file variable": {`refused,,False\n`, "no agent reported", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := runRefusesBTF(t, tc.pods)
			if (err == nil) != tc.passes || !strings.Contains(out, tc.says) {
				t.Errorf("err = %v, output = %s; want passes=%v saying %q", err, out, tc.passes, tc.says)
			}
		})
	}
}
