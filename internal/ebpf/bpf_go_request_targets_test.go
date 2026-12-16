package ebpf

import (
	"strings"
	"testing"
)

func TestAGoHandlerNamesOnlyTheRequestItOpened(t *testing.T) {
	text := bpfSource(t, "gorequest.c")
	begin := functionBody(t, text, "go_request_begin")
	opened := strings.Index(begin, "oncpu_begin_goroutine(GO_REQUEST_GOROUTINE(ctx), kind, correlation_id)")
	named := strings.Index(begin, "go_request_name(ctx, correlation_id)")
	if opened < 0 || named < opened || !strings.Contains(begin, "ONCPU_FLAG_REQUESTS") {
		t.Error("a handler must name only a request it opened, and only while requests are stamped")
	}
	name := functionBody(t, text, "go_request_name")
	for _, want := range []string{"bpf_get_attach_cookie(ctx)", "first != '/'", "GO_METHOD_MAX", "MAX_STRING_LEN - 1"} {
		if !strings.Contains(name, want) {
			t.Errorf("go_request_name lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "oncpu.h"), "oncpu_begin_goroutine"), "return 0;") {
		t.Error("oncpu_begin_goroutine must say when it kept an outer request instead of opening one")
	}
}

func TestARequestTargetLeavesWithItsRequest(t *testing.T) {
	done := functionBody(t, bpfSource(t, "oncpu.c"), "podtrace_emit_request_done")
	for _, want := range []string{"kind & REQUEST_DONE_GO", "&go_request_targets, &correlation_id", "bpf_map_delete_elem(&go_request_targets"} {
		if !strings.Contains(done, want) {
			t.Errorf("podtrace_emit_request_done lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "oncpu.h"), "oncpu_abandon_goroutine"), "bpf_map_delete_elem(&go_request_targets") {
		t.Error("an abandoned request must drop its target")
	}
	block, ok := mapBlock(bpfSource(t, "maps.h"), "go_request_targets")
	if !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
		t.Error("go_request_targets must be an LRU so a request that never finishes ages out")
	}
}
