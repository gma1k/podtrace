//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const dnsQueryTypeWorkerServer = "PODTRACE_DNS_QUERY_TYPE_WORKER_SERVER"

var dnsQueryTypeCases = []struct {
	name  string
	qtype uint16
}{
	{"short.test", 1},
	{strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".svc.cluster.local", 1},
	{strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + "." + strings.Repeat("e", 63) + "." + strings.Repeat("f", 50), 28},
	{strings.Repeat("1.", 32) + "ip6.arpa", 12},
	{strings.Repeat("x.", 126) + "y", 16},
}

func TestKernelDNSQueryTypeWorker(t *testing.T) {
	server := os.Getenv(dnsQueryTypeWorkerServer)
	if server == "" {
		t.Skip("only runs as the child of the DNS query type kernel test")
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	reply := make([]byte, 1024)
	for i, tc := range dnsQueryTypeCases {
		query := dnsQuery(uint16(0x3001+i), tc.name)
		binary.BigEndian.PutUint16(query[len(query)-4:], tc.qtype)
		if _, err := conn.Write(query); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := conn.Read(reply); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("done")
}

func echoDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1:53: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(buf[2:4], 0x8180)
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestKernelAQueryKeepsItsTypeWhateverItsNameLength(t *testing.T) {
	w := newFSWorker(t, "dns-qtype")
	server := echoDNS(t)
	tr := dnsTracer(t, true, w)
	runInCgroup(t, w.cgroup, "TestKernelDNSQueryTypeWorker", dnsQueryTypeWorkerServer+"="+server)

	got := map[uint16]uint16{}
	for _, r := range readPayloadRecords(t, tr) {
		if r.CgroupID == w.id {
			got[r.TxID] = uint16(r.QType)
		}
	}
	for i, tc := range dnsQueryTypeCases {
		if qtype, ok := got[uint16(0x3001+i)]; !ok || qtype != tc.qtype {
			t.Errorf("query for a %d byte name in %d labels: type %d (seen %v), want %d",
				len(tc.name), strings.Count(tc.name, ".")+1, qtype, ok, tc.qtype)
		}
	}
}
