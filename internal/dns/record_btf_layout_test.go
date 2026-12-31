package dns

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/gma1k/podtrace/internal/ebpf/bpftest"
)

func builtObjectPath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "internal", "ebpf", "embedded", "podtrace."+runtime.GOARCH+".bpf.o")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("module root not found")
		}
		dir = parent
	}
}

func TestParseRecordReadsTheCompiledRecordLayout(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(builtObjectPath(t))
	if err != nil {
		bpftest.SkipUnlessRequired(t, "BPF object not built: %v", err)
	}
	var st *btf.Struct
	if err := spec.Types.TypeByName("dns_payload_record", &st); err != nil {
		t.Fatal(err)
	}
	if st.Size != recordHeaderSize {
		t.Fatalf("C record is %d bytes, ParseRecord reads a %d-byte header", st.Size, recordHeaderSize)
	}
	want := map[string]uint32{
		"cgroup_id": 0, "timestamp": 8, "latency_ns": 16, "pid": 24, "server_ip": 28, "server_ip6": 32,
		"txid": 48, "qtype": 50, "payload_len": 52, "transport": 54, "is_v6": 55, "rcode": 56,
		"agg_recorded": 57, "_pad": 58, "qname": recordQueryNameOffset,
	}
	for _, m := range st.Members {
		off, ok := want[m.Name]
		if !ok {
			t.Errorf("C field %s is not read by ParseRecord", m.Name)
			continue
		}
		if m.Offset.Bytes() != off {
			t.Errorf("%s: C offset %d, ParseRecord reads %d", m.Name, m.Offset.Bytes(), off)
		}
		if m.Name == "qname" {
			if size, err := btf.Sizeof(m.Type); err != nil || size != recordQueryNameSize {
				t.Errorf("qname is %d bytes (%v), ParseRecord reads %d", size, err, recordQueryNameSize)
			}
		}
	}
}
