//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/dns"
)

const (
	dnsQueryNameWorkerServer = "PODTRACE_DNS_QUERY_NAME_WORKER_SERVER"
	dnsAskedName             = "asked.test"
	dnsSwappedName           = "swapped.test"
)

var dnsLongName = strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 40) + ".test"

func TestKernelDNSQueryNameWorker(t *testing.T) {
	server := os.Getenv(dnsQueryNameWorkerServer)
	if server == "" {
		t.Skip("only runs as the child of the DNS query name kernel test")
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
	reply := make([]byte, 512)
	for i, name := range []string{dnsAskedName, dnsLongName, "MiXeD.Test"} {
		query := make([]byte, 12, 256)
		binary.BigEndian.PutUint16(query[0:2], uint16(0x2001+i))
		binary.BigEndian.PutUint16(query[2:4], 0x0100)
		binary.BigEndian.PutUint16(query[4:6], 1)
		for _, l := range strings.Split(name, ".") {
			query = append(query, byte(len(l)))
			query = append(query, l...)
		}
		query = append(query, 0, 0, 1, 0, 1)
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

func encodeQuestion(name string) []byte {
	var out []byte
	for _, l := range strings.Split(name, ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0, 0, 1, 0, 1)
}

func serveQueryNameDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1:53: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = pc.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			name := qnameOf(buf[:n])
			resp := append([]byte(nil), buf[:12]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			if name == dnsAskedName {
				name = dnsSwappedName
			}
			resp = append(resp, encodeQuestion(name)...)
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 9)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestKernelAPayloadAnswerIsBoundToTheNameThePodAsked(t *testing.T) {
	w := newFSWorker(t, "dns-qname")
	server := serveQueryNameDNS(t)
	tr := dnsTracer(t, true, w)
	runInCgroup(t, w.cgroup, "TestKernelDNSQueryNameWorker", dnsQueryNameWorkerServer+"="+server)

	byTxid := map[uint16]dns.Record{}
	for _, r := range readPayloadRecords(t, tr) {
		if r.CgroupID == w.id {
			byTxid[r.TxID] = r
		}
	}
	if len(byTxid) != 3 {
		t.Fatalf("%d payload records from the worker, want 3", len(byTxid))
	}

	swapped := byTxid[0x2001]
	if swapped.QueryName != dnsAskedName || swapped.Msg.QName != dnsSwappedName {
		t.Fatalf("bound %q, echoed %q", swapped.QueryName, swapped.Msg.QName)
	}
	if swapped.Name() != dnsAskedName || len(swapped.ResolvedIPs()) != 0 {
		t.Errorf("a response naming another question was reported as %q with %v", swapped.Name(), swapped.ResolvedIPs())
	}

	long := byTxid[0x2002]
	if len(long.QueryName) >= len(dnsLongName) || !strings.HasPrefix(dnsLongName, long.QueryName) {
		t.Fatalf("the kernel kept %d of %d bytes of the long name: %q", len(long.QueryName), len(dnsLongName), long.QueryName)
	}
	if long.Name() != dnsLongName || len(long.ResolvedIPs()) != 1 {
		t.Errorf("the long name was reported as %q with %v; its truncated binding must still match", long.Name(), long.ResolvedIPs())
	}

	mixed := byTxid[0x2003]
	if mixed.QueryName != "MiXeD.Test" || mixed.Name() != "MiXeD.Test" || len(mixed.ResolvedIPs()) != 1 {
		t.Errorf("bound %q, name %q, ips %v", mixed.QueryName, mixed.Name(), mixed.ResolvedIPs())
	}
}
