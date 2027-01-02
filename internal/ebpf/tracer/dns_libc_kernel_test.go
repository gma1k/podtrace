//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
)

const (
	libcWorkerEtc   = "PODTRACE_LIBC_WORKER_ETC"
	libcWorkerNames = "localhost noerror.test nxdomain.test servfail.test"
)

func TestKernelLibcDNSWorker(t *testing.T) {
	etc := os.Getenv(libcWorkerEtc)
	if etc == "" {
		t.Skip("only runs as the child of the libc DNS kernel test")
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, ""); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(etc, "/etc", "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	script := "for n in " + libcWorkerNames + "; do getent hosts $n >/dev/null; done; echo done"
	if err := syscall.Exec("/bin/sh", []string{"sh", "-c", script}, os.Environ()); err != nil {
		t.Fatal(err)
	}
}

func TestKernelGethostbynameLookupsAreClassedLikeGetaddrinfo(t *testing.T) {
	w := newFSWorker(t, "dns-libc")
	server := serveDNS(t)
	tr := dnsTracer(t, false, w)

	links := probes.AttachDNSProbes(tr.collection, "")
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	if len(links) < 4 {
		t.Skipf("%d libc resolver probes attached; this libc lacks gethostbyname_r or gethostbyname2_r", len(links))
	}

	host, _, _ := splitHostPort(server)
	runInCgroup(t, w.cgroup, "TestKernelLibcDNSWorker", libcWorkerEtc+"="+resolverEtc(t, host))

	rows, err := tr.DrainKernelMetrics()
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]uint64{}
	failed := map[string]bool{}
	for _, r := range rows {
		if r.Key.CgroupID != w.id || events.EventType(r.Key.EventType) != events.EventDNS {
			continue
		}
		v := kernelagg.DecodeVariant(r.Key.Variant)
		if v.Transport != events.DNSSourceLibc {
			continue
		}
		answer := events.DNSAnswerOfClass(v.StatusClass)
		answers[answer] += r.Value.Count
		failed[answer] = failed[answer] || v.IsError
	}

	for _, want := range []string{events.DNSAnswerNoError, events.DNSAnswerNXDomain, events.DNSAnswerServFail} {
		if answers[want] == 0 {
			t.Errorf("no %s lookup from gethostbyname: %v", want, answers)
		}
	}
	if answers[events.DNSAnswerOther] != 0 {
		t.Errorf("%d lookups classed other: h_errno was not read, so a known failure lost its class (%v)",
			answers[events.DNSAnswerOther], answers)
	}
	if failed[events.DNSAnswerNoError] || failed[events.DNSAnswerNXDomain] || !failed[events.DNSAnswerServFail] {
		t.Errorf("error bits %v: only the server failure is a failure", failed)
	}
}

func resolverEtc(t *testing.T, nameserver string) string {
	t.Helper()
	files := map[string][]byte{
		"resolv.conf":   []byte("nameserver " + nameserver + "\noptions timeout:1 attempts:1\n"),
		"nsswitch.conf": []byte("hosts: files dns\n"),
		"hosts":         []byte("127.0.0.1 localhost\n"),
	}
	if cache, err := os.ReadFile("/etc/ld.so.cache"); err == nil {
		files["ld.so.cache"] = cache
	}
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func splitHostPort(addr string) (string, string, error) {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i], addr[i+1:], nil
		}
	}
	return addr, "", nil
}
