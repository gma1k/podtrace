package ebpf

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestEveryReserveOnTheEventsRingCountsAFullRing(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	if block, ok := mapBlock(maps, "events_ring_drops"); !ok || !strings.Contains(block, "BPF_MAP_TYPE_PERCPU_ARRAY") {
		t.Fatal("events_ring_drops must be a per-CPU counter")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "helpers.h"), "emit_event"), "if (!rec) {\n\t\tevents_ring_drop_inc();\n\t\treturn -1;") {
		t.Error("emit_event must count a record it could not reserve")
	}

	dir := os.DirFS(locateBPFDir(t))
	files, err := fs.Glob(dir, "*.c")
	if err != nil {
		t.Fatal(err)
	}
	reserve := regexp.MustCompile(`struct event \*(\w+) = bpf_ringbuf_reserve\(&events, sizeof\(\*\w+\), 0\);\n(\s*)`)
	sites := 0
	for _, file := range files {
		src, err := fs.ReadFile(dir, file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		for _, m := range reserve.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			after := text[m[1]:]
			if name == "pe" {
				continue
			}
			sites++
			if !strings.HasPrefix(after, "if (!"+name+") {") {
				t.Errorf("%s: the reserve of %s is not followed by its single null check", file, name)
				continue
			}
			branch := after[:strings.Index(after, "}")]
			if !strings.Contains(branch, "events_ring_drop_inc();") {
				t.Errorf("%s: a full ring drops %s without counting it", file, name)
			}
		}
	}
	if sites < 5 {
		t.Errorf("found %d reserve sites on the events ring, expected at least 5", sites)
	}
}

func TestTheDNSPayloadScratchReserveIsNotALostEvent(t *testing.T) {
	ingress := functionBody(t, bpfSource(t, "dns.c"), "dns_ingress")
	at := strings.Index(ingress, "struct event *pe = bpf_ringbuf_reserve(&events, sizeof(*pe), 0);")
	if at < 0 {
		t.Fatal("the payload path no longer reserves its aggregation scratch")
	}
	if !strings.Contains(ingress[at:], "bpf_ringbuf_discard(pe, 0);") {
		t.Error("the aggregation scratch must always be discarded; the payload record carries the answer")
	}
}
